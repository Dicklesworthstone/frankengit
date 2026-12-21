#!/usr/bin/env python3
"""Real fg binary E2E campaign for FG-045: issues, discussions, cross-references,
fgit-doc anchored comments, notification inbox rebuilds, and schema evolution."""
import argparse
import json
import pathlib
import subprocess
import sys


def campaign(fg, work, fmt):
    if not __debug__:
        raise RuntimeError("This campaign requires Python assertions. Run python3 -I.")
    root = work / ("node-" + fmt)
    tenant = "11" * 16
    repository = "22" * 16
    author = "33" * 16
    reviewer = "44" * 16
    calls = 0
    checks = []

    def passed(name):
        checks.append(name)
        print(f"FG045-{fmt}-{name} passed", flush=True)

    def emit_stderr(data, args):
        if data:
            print(
                f"FG_STDERR format={fmt} command={calls} {' '.join(map(str, args[:3]))}",
                file=sys.stderr,
                flush=True,
            )
            sys.stderr.write(data.decode(errors="replace"))
            if not data.endswith(b"\n"):
                sys.stderr.write("\n")
            sys.stderr.flush()

    def invoke(args, expected=0, decode=True, check_node_meta=True):
        nonlocal calls
        calls += 1
        try:
            result = subprocess.run(
                [str(fg), *map(str, args)], capture_output=True, timeout=90
            )
        except subprocess.TimeoutExpired as error:
            emit_stderr(error.stderr, args)
            raise
        emit_stderr(result.stderr, args)
        if result.returncode != expected:
            raise AssertionError(
                f"{args[:3]}: exit {result.returncode}, expected {expected}\n"
                f"STDOUT: {result.stdout.decode(errors='replace')}\n"
                f"STDERR: {result.stderr.decode(errors='replace')}"
            )
        if not decode:
            return result
        value = json.loads(result.stdout)
        if check_node_meta:
            assert value["node_closed"] is True, value
            assert value["tenant_id"] == tenant and value["repository_id"] == repository
            assert value["object_format"] == fmt
        return value

    def issue_cmd(action, number, version, key, principal=author, fields=()):
        args = [
            "issue",
            action,
            root,
            tenant,
            repository,
            number,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            principal,
            "--idempotency-key",
            key,
        ]
        if version is not None:
            args.extend(["--expected-version", version])
        args.extend(fields)
        return args

    def issue_mut(action, number, version, key, principal=author, fields=(), expected=0):
        value = invoke(issue_cmd(action, number, version, key, principal, fields), expected)
        assert value["type"] == "issue_publication"
        assert value["number"] == number
        assert value["expected_version"] == version
        assert value["principal_id"] == principal
        assert value["command_committed"] == (expected == 0)
        assert value["outcome"] == ("committed" if expected == 0 else "refused")
        assert value["refs_changed"] is False
        assert key not in json.dumps(value), "idempotency key must never leak"
        return value

    def same_outcome(first, replay):
        for field in (
            "tx_id",
            "decision_sequence",
            "repository_commit_id",
            "refusal_record_id",
            "refusal_code",
            "outcome",
        ):
            assert first[field] == replay[field], f"mismatch on {field}"

    # Initialize repository node
    invoke(["init", root, tenant, repository, fmt], decode=False)

    # 1. ISSUE-LIFECYCLE (open, edit, labels, assign, milestone, lock/unlock, close/reopen, retries)
    opening_body = (
        "# Spec Bug\n\n"
        "Fixes #2 and references PR #9 and commit deadbeef.\n"
        "Second paragraph mentions café 🦀 anchor target.\n"
    )
    opened = issue_mut(
        "open",
        1,
        0,
        "issue-open-1",
        fields=("--title", "FG-045 lifecycle", "--body", opening_body, "--label", "bug"),
    )
    # Idempotent retry returns identical decision.
    same_outcome(
        opened,
        issue_mut(
            "open",
            1,
            0,
            "issue-open-1",
            fields=("--title", "FG-045 lifecycle", "--body", opening_body, "--label", "bug"),
        ),
    )
    # Outcome recovery is read-only and matches.
    recovered = invoke(
        [
            "outcome",
            root,
            tenant,
            repository,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            author,
            "--idempotency-key",
            "issue-open-1",
        ]
    )
    assert recovered["terminal"] is True and recovered["read_only"] is True
    assert recovered["transaction"]["tx_id"] == opened["tx_id"]

    # Stale expected version refuses canonically (exit 3).
    issue_mut(
        "close",
        1,
        99,
        "issue-stale-close",
        expected=3,
    )

    # Labels, assign, unassign, milestone open + attach + clear, lock + refusal + unlock, close + reopen.
    issue_mut("add-labels", 1, None, "issue-add-labels", fields=("--label", "triage"))
    issue_mut("assign", 1, 2, "issue-assign", fields=("--assignee", reviewer))
    issue_mut("unassign", 1, 3, "issue-unassign", fields=("--assignee", reviewer))
    invoke(
        [
            "milestone",
            "open",
            root,
            tenant,
            repository,
            1,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            author,
            "--idempotency-key",
            "ms-open-1",
            "--expected-version",
            0,
            "--title",
            "v1.0",
            "--body",
            "First release",
        ]
    )
    issue_mut(
        "set-milestone",
        1,
        4,
        "issue-set-ms",
        fields=("--milestone", 1, "--expected-milestone-version", 1),
    )
    issue_mut("clear-milestone", 1, 5, "issue-clear-ms")
    issue_mut("lock", 1, 6, "issue-lock")
    # Comment while locked is canonically refused.
    issue_mut(
        "comment",
        1,
        7,
        "issue-locked-comment",
        principal=reviewer,
        fields=("--body", "blocked while locked"),
        expected=3,
    )
    issue_mut("unlock", 1, 7, "issue-unlock")
    issue_mut("close", 1, 8, "issue-close")
    issue_mut("reopen", 1, 9, "issue-reopen")
    issue_mut("append-comment", 1, None, "issue-append", fields=("--body", "Appended note"))
    shown_after_lifecycle = invoke(
        [
            "issue",
            "show",
            root,
            tenant,
            repository,
            1,
            "--trusted-local",
            "--object-format",
            fmt,
        ]
    )
    assert shown_after_lifecycle["issue"]["version"] == 11
    assert shown_after_lifecycle["issue"]["state"] == "open"
    assert shown_after_lifecycle["issue"]["labels"] == ["bug", "triage"]
    assert shown_after_lifecycle["issue"]["comments"] == 1
    assert shown_after_lifecycle["issue"]["cross_references"] == []
    passed("ISSUE-LIFECYCLE")

    # 2. TYPED-CROSS-REFS
    commit_hex = "a1" * 20 if fmt == "sha1" else "b2" * 32
    wrong_commit_hex = "b2" * 32 if fmt == "sha1" else "a1" * 20

    # Cross-hash-domain commit OID is rejected before mutation (exit 2).
    invoke(
        issue_cmd("link", 1, 11, "link-wrong-hash", fields=("--commit", wrong_commit_hex)),
        expected=2,
        decode=False,
    )

    issue_mut("link", 1, 11, "link-pr", fields=("--pr", 9, "--note", "implements fix"))
    issue_mut("link", 1, 12, "link-issue2", fields=("--issue", 2, "--note", "blocks #2"))
    issue_mut("link", 1, 13, "link-disc", fields=("--discussion", 1, "--note", "design"))
    issue_mut("link", 1, 14, "link-commit", fields=("--commit", commit_hex, "--note", "repro"))

    # Self-reference fails closed before node I/O (exit 2); duplicate cross-reference refuses canonically (exit 3).
    invoke(
        issue_cmd("link", 1, 15, "link-self", fields=("--issue", 1)),
        expected=2,
        decode=False,
    )
    issue_mut("link", 1, 15, "link-dup", fields=("--pr", 9), expected=3)

    # Unlink issue #2, then unlinking again fails closed (exit 3).
    issue_mut("unlink", 1, 15, "unlink-issue2", fields=("--issue", 2))
    issue_mut("unlink", 1, 16, "unlink-issue2-again", fields=("--issue", 2), expected=3)

    shown_refs = invoke(
        [
            "issue",
            "show",
            root,
            tenant,
            repository,
            1,
            "--trusted-local",
            "--object-format",
            fmt,
        ]
    )
    edges = shown_refs["issue"]["cross_references"]
    assert len(edges) == 3, edges
    edge_pairs = {(e["target_kind"], e["target_id"]) for e in edges}
    assert edge_pairs == {
        ("pull_request", "9"),
        ("discussion", "1"),
        ("commit", commit_hex),
    }, edge_pairs
    passed("TYPED-CROSS-REFS")

    # 3. DOC-ANCHORED-COMMENT (real fgit-doc anchor over UTF-8 phrase)
    opening_bytes = opening_body.encode("utf-8")
    phrase = "café 🦀 anchor target.".encode("utf-8")
    byte_start = opening_bytes.index(phrase)
    byte_end = byte_start + len(phrase)

    # Mid-UTF-8 char span fails closed (exit 2).
    cafe_start = opening_bytes.index("café".encode("utf-8"))
    invoke(
        issue_cmd(
            "comment",
            1,
            16,
            "bad-utf8-anchor",
            principal=reviewer,
            fields=(
                "--body",
                "Invalid mid-char anchor",
                "--anchor-version",
                1,
                "--anchor-start",
                cafe_start,
                "--anchor-end",
                cafe_start + 4,
            ),
        ),
        expected=2,
        decode=False,
    )

    anchored_receipt = issue_mut(
        "comment",
        1,
        16,
        "anchored-comment-1",
        principal=reviewer,
        fields=(
            "--body",
            "Anchored review note on UTF-8 paragraph",
            "--anchor-version",
            1,
            "--anchor-start",
            byte_start,
            "--anchor-end",
            byte_end,
        ),
    )
    anchor_meta = anchored_receipt["action"]["anchor"]
    assert anchored_receipt["action"]["name"] == "comment-anchored"
    assert anchor_meta["target_version"] == 1
    assert anchor_meta["byte_start"] == byte_start
    assert anchor_meta["byte_end"] == byte_end
    assert len(anchor_meta["anchor_id"]) == 64
    assert len(anchor_meta["parse_profile_sha256"]) == 64

    # Retrying the identical anchored comment command recovers the exact same TxId & anchor.
    same_outcome(
        anchored_receipt,
        issue_mut(
            "comment",
            1,
            16,
            "anchored-comment-1",
            principal=reviewer,
            fields=(
                "--body",
                "Anchored review note on UTF-8 paragraph",
                "--anchor-version",
                1,
                "--anchor-start",
                byte_start,
                "--anchor-end",
                byte_end,
            ),
        ),
    )
    shown_anchored = invoke(
        [
            "issue",
            "show",
            root,
            tenant,
            repository,
            1,
            "--trusted-local",
            "--object-format",
            fmt,
        ]
    )
    last_ev = shown_anchored["events"][-1]
    assert last_ev["version"] == 17
    assert last_ev["action"]["name"] == "comment-anchored"
    assert last_ev["action"]["anchor"] == anchor_meta
    passed("DOC-ANCHORED-COMMENT")

    # 4. DISCUSSION-ISOLATION
    invoke(
        [
            "discussion",
            "open",
            root,
            tenant,
            repository,
            1,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            reviewer,
            "--idempotency-key",
            "disc-open-1",
            "--expected-version",
            0,
            "--title",
            "RFC Discussion 1",
            "--body",
            "Separate discussion aggregate at #1",
        ]
    )
    shown_again = invoke(
        [
            "issue",
            "show",
            root,
            tenant,
            repository,
            1,
            "--trusted-local",
            "--object-format",
            fmt,
        ]
    )
    assert shown_again["issue"]["version"] == 17
    assert shown_again["issue"]["title"] == "FG-045 lifecycle"
    passed("DISCUSSION-ISOLATION")

    # 5. INBOX-PREFS-AND-REBUILD
    def inbox_args(action, *flags, principal=author):
        return [
            "inbox", action, root, tenant, repository, "--trusted-local",
            "--object-format", fmt, "--principal", principal, *flags,
        ]

    def inbox(*flags, action="list", principal=author):
        page = invoke(inbox_args(action, *flags, principal=principal))
        assert page["type"] == "notification_inbox"
        assert page["principal_id"] == principal and page["read_only"] is True
        assert page["complete"] is (page["next_after"] is None)
        if action == "rebuild":
            assert page["rebuilt"] is True
        return page

    author_inbox = inbox()
    assert len(author_inbox["threads"]) == 1
    assert author_inbox["threads"][0]["number"] == "1"
    assert author_inbox["threads"][0]["unread"] is True
    assert author_inbox["threads"][0]["latest_other_version"] == "17"
    assert "author" in author_inbox["threads"][0]["reasons"]

    # Reviewer also sees issue #1 because CommentAnchored records participation.
    reviewer_inbox = inbox(principal=reviewer)
    assert len(reviewer_inbox["threads"]) == 1
    assert "participant" in reviewer_inbox["threads"][0]["reasons"]

    # Subscribe -> mark read -> mute -> automatic -> unread
    for step_idx, (act, extra, mode, through) in enumerate(
        [
            ("subscribe", (), "subscribed", None),
            ("read", ("--read-through", "17"), "subscribed", "17"),
            ("mute", (), "muted", "17"),
            ("automatic", (), "participating", "17"),
            ("unread", (), "participating", None),
        ]
    ):
        receipt = invoke(
            [
                "inbox",
                act,
                root,
                tenant,
                repository,
                1,
                "--trusted-local",
                "--object-format",
                fmt,
                "--principal",
                author,
                "--expected-version",
                step_idx,
                "--idempotency-key",
                f"inbox-pref-{step_idx}",
                *extra,
            ]
        )
        assert receipt["command_committed"] is True and receipt["action"] == act
        current = inbox("--include-muted")
        thread, = current["threads"]
        assert thread["number"] == "1" and thread["preference_version"] == str(step_idx + 1)
        assert thread["mode"] == mode and thread["read_through"] == through
        assert thread["unread"] is (through is None)
        assert ("subscribed" in thread["reasons"]) == (mode == "subscribed")
        if mode == "muted":
            assert inbox()["threads"] == []

    before_rebuild = inbox()
    assert before_rebuild["threads"] == current["threads"]
    # Corrupt every derived SQLite file under projections/inbox and explicitly rebuild.
    inbox_dir = root / "projections" / "inbox"
    sqlite_files = list(inbox_dir.glob("*.sqlite"))
    assert sqlite_files, "expected derived SQLModel inbox projection file on disk"
    neighbors = {}
    for db_file in sqlite_files:
        # Recovery owns exact database files. An operator copy may share the
        # full filename, even including a genuine WAL suffix.
        for suffix in (".operator-note", "-wal.saved"):
            adjacent = db_file.with_name(db_file.name + suffix)
            with adjacent.open("xb") as marker:
                neighbors[adjacent] = b"retained " + adjacent.name.encode()
                marker.write(neighbors[adjacent])
        db_file.write_bytes(b"corrupted-projection-bytes")

    rebuilt = invoke(
        [
            "inbox",
            "rebuild",
            root,
            tenant,
            repository,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            author,
            "--expected-head",
            before_rebuild["snapshot_token"],
        ]
    )
    assert rebuilt["rebuilt"] is True
    assert rebuilt["threads"] == before_rebuild["threads"]
    assert rebuilt["source_head"] == before_rebuild["source_head"]
    assert rebuilt["forge_position_root"] == before_rebuild["forge_position_root"]
    assert rebuilt["outbox_root"] == before_rebuild["outbox_root"]
    for adjacent, expected in neighbors.items():
        assert adjacent.read_bytes() == expected, "inbox rebuild changed a neighboring file"

    # Discussion inbox is isolated and rebuilds cleanly too.
    disc_list = invoke(
        [
            "inbox",
            "list",
            root,
            tenant,
            repository,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            reviewer,
            "--kind",
            "discussion",
        ]
    )
    disc_rebuild = invoke(
        [
            "inbox",
            "rebuild",
            root,
            tenant,
            repository,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            reviewer,
            "--kind",
            "discussion",
        ]
    )
    assert disc_rebuild["rebuilt"] is True
    assert disc_rebuild["threads"] == disc_list["threads"]
    assert len(disc_rebuild["threads"]) == 1
    passed("INBOX-PREFS-AND-REBUILD")

    # 6. SCHEMA-EVOLUTION-UPCAST
    # 6a. Historical v1 stream upcasts deterministically to v2 with both versions stamped.
    v1_path = work / f"v1-{fmt}.ndjson"
    v1_lines = [
        {
            "kind": "v1",
            "number": 1,
            "version": 1,
            "actor": author,
            "action": "open",
            "title": "Legacy V1 Issue",
            "body": "Original historical v1 body",
        },
        {
            "kind": "v1",
            "number": 1,
            "version": 2,
            "actor": reviewer,
            "action": "comment",
            "body": "Historical v1 comment",
        },
        {
            "kind": "v1",
            "number": 1,
            "version": 3,
            "actor": author,
            "action": "close",
        },
    ]
    v1_path.write_text("\n".join(json.dumps(row) for row in v1_lines) + "\n", encoding="utf-8")
    v1_proj = invoke(
        ["events", "replay-issues", v1_path, "--mode", "authoritative"],
        expected=0,
        check_node_meta=False,
    )
    assert v1_proj["event_schema"] == "forge-issue-event@2.0"
    assert v1_proj["projector_version"] == "forge-issue-projector@2.0"
    assert v1_proj["upcasted_events"] == 3
    assert v1_proj["completeness"] == "complete"
    assert v1_proj["issues"][0]["title"] == "Legacy V1 Issue"
    assert v1_proj["issues"][0]["state"] == "closed"
    assert v1_proj["issues"][0]["comments"] == 1

    # 6b. Raw envelopes_hex replay matches identically; tampering 1 nibble fails closed (exit 3).
    raw_env_path = work / f"raw-env-{fmt}.ndjson"
    raw_env_path.write_text(
        "\n".join(json.dumps({"envelope_hex": h}) for h in v1_proj["envelopes_hex"]) + "\n",
        encoding="utf-8",
    )
    raw_proj = invoke(
        ["events", "replay-issues", raw_env_path],
        expected=0,
        check_node_meta=False,
    )
    assert raw_proj["issues"] == v1_proj["issues"]

    tampered_hex = v1_proj["envelopes_hex"][0]
    tampered_hex = tampered_hex[:-1] + ("1" if tampered_hex[-1] == "0" else "0")
    tamper_path = work / f"tamper-{fmt}.ndjson"
    tamper_path.write_text(json.dumps({"envelope_hex": tampered_hex}) + "\n", encoding="utf-8")
    tamper_res = invoke(
        ["events", "replay-issues", tamper_path],
        expected=3,
        check_node_meta=False,
    )
    assert tamper_res["refusal"] == "tampered_historical_bytes"

    # 6c. Replay real live v2 issue event frames pulled directly from `fg events`!
    events_page = invoke(
        [
            "events",
            root,
            tenant,
            repository,
            "--trusted-local",
            "--object-format",
            fmt,
            "--limit",
            100,
        ]
    )
    live_issue_frames = [
        {"kind": "v2", "event_frame_hex": ev["event_frame_hex"]}
        for ev in events_page["events"]
        if ev["aggregate"].startswith("issue/")
    ]
    assert len(live_issue_frames) == 17, len(live_issue_frames)
    live_v2_path = work / f"live-v2-{fmt}.ndjson"
    live_v2_path.write_text(
        "\n".join(json.dumps(row) for row in live_issue_frames) + "\n", encoding="utf-8"
    )
    live_proj = invoke(
        ["events", "replay-issues", live_v2_path],
        expected=0,
        check_node_meta=False,
    )
    assert live_proj["upcasted_events"] == 0
    assert live_proj["events_replayed"] == 17
    assert live_proj["issues"][0]["version"] == 17
    assert live_proj["issues"][0]["cross_references"] == shown_refs["issue"]["cross_references"]

    # 6d. Unknown REQUIRED event blocks BOTH authoritative and non-authoritative projections.
    req_path = work / f"unknown-req-{fmt}.ndjson"
    req_lines = [
        *v1_lines[:1],
        {
            "kind": "extension",
            "number": 1,
            "version": 2,
            "schema": "forge-future-required@9.0",
            "requirement": "required",
            "payload_hex": "cafe",
        },
    ]
    req_path.write_text("\n".join(json.dumps(row) for row in req_lines) + "\n", encoding="utf-8")
    for mode in ("authoritative", "non-authoritative"):
        req_res = invoke(
            ["events", "replay-issues", req_path, "--mode", mode],
            expected=3,
            check_node_meta=False,
        )
        assert req_res["refusal"] == "unknown_required_event"

    # 6e. Unknown OPTIONAL extension blocks authoritative, degrades non-authoritative with explicit incompleteness.
    opt_path = work / f"unknown-opt-{fmt}.ndjson"
    opt_lines = [
        *v1_lines[:1],
        {
            "kind": "extension",
            "number": 1,
            "version": 2,
            "schema": "forge-issue-reactions@1.0",
            "requirement": "optional_extension",
            "payload_hex": "deadbeef",
        },
    ]
    opt_path.write_text("\n".join(json.dumps(row) for row in opt_lines) + "\n", encoding="utf-8")
    opt_auth = invoke(
        ["events", "replay-issues", opt_path, "--mode", "authoritative"],
        expected=3,
        check_node_meta=False,
    )
    assert opt_auth["refusal"] == "unknown_optional_extension"
    opt_non_auth = invoke(
        ["events", "replay-issues", opt_path, "--mode", "non-authoritative"],
        expected=0,
        check_node_meta=False,
    )
    assert opt_non_auth["completeness"] == "incomplete_optional_extensions"
    assert opt_non_auth["skipped_optional_count"] == 1
    assert opt_non_auth["skipped_optional_schemas"] == ["forge-issue-reactions@1.0"]
    assert opt_non_auth["first_skipped_position"] == 2
    passed("SCHEMA-EVOLUTION-UPCAST")

    # Add to the live repository only after checking every original issue frame.
    # Own activity on #2 must not consume the next unread slot after #1.
    for number in (2, 3, 4):
        issue_mut(
            "open", number, 0, f"inbox-open-{number}",
            fields=("--title", f"Inbox thread {number}", "--body", "Inbox continuation"),
        )
        if number != 2:
            issue_mut(
                "comment", number, 1, f"inbox-comment-{number}", principal=reviewer,
                fields=("--body", "An update from a second author"),
            )

    def numbers(page):
        return [thread["number"] for thread in page["threads"]]

    whole = inbox("--unread-only")
    assert numbers(whole) == ["1", "3", "4"] and whole["complete"] is True
    token = whole["snapshot_token"]
    flags = ("--unread-only", "--limit", 1, "--expected-head", token)
    first = inbox(*flags)
    assert numbers(first) == ["1"] and first["next_after"] == "1"
    missing_pin = invoke(
        inbox_args("list", "--after", first["next_after"]), expected=2, decode=False
    )
    assert b"nonzero --after requires --expected-head" in missing_pin.stderr

    # Change exactly one preference. Check both the new view and the original
    # pinned continuation, including a rebuild between the two cursor steps.
    mute = invoke([
        "inbox", "mute", root, tenant, repository, 3, "--trusted-local",
        "--object-format", fmt, "--principal", author, "--expected-version", 0,
        "--idempotency-key", "inbox-mute-3",
    ])
    assert mute["command_committed"] is True
    latest = inbox("--unread-only")
    assert latest["snapshot_token"] != token and numbers(latest) == ["1", "4"]
    with_muted = inbox("--unread-only", "--include-muted")
    assert numbers(with_muted) == ["1", "3", "4"]
    assert with_muted["threads"][1]["mode"] == "muted"
    assert with_muted["threads"][1]["unread"] is True
    second = inbox(*flags, "--after", first["next_after"], action="rebuild")
    assert numbers(second) == ["3"] and second["next_after"] == "3"
    last = inbox(*flags, "--after", second["next_after"])
    assert numbers(last) == ["4"] and last["complete"] is True
    for page in (first, second, last):
        for field in ("source_head", "source_generation", "snapshot_token",
                      "forge_position_root", "outbox_root"):
            assert page[field] == whole[field], field
    assert first["threads"] + second["threads"] + last["threads"] == whole["threads"]
    assert inbox("--unread-only") == latest
    assert inbox("--unread-only", action="rebuild")["threads"] == latest["threads"]
    passed("INBOX-PINNED-CONTINUATION")

    return {"format": fmt, "result": "passed", "calls": calls, "checks": checks}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True)
    args = parser.parse_args()
    fg = pathlib.Path(args.fg)
    work = pathlib.Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    rows = [campaign(fg, work, fmt) for fmt in ("sha1", "sha256")]
    (work / "results.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
