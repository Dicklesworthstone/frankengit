"""FG-032b. Replay both sides of a lost activation reply against closed native
stores. Only the interrupted worker record is reconstructed. The generation
IDs, stores, decisions and HTTP reads all come from fg. No live power cut.
"""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from initial_search_maintenance import PRINCIPAL, REPOSITORY, TENANT, listening, query, scoped_readers

REF = "refs/heads/main"
ROUTES = ("search-initial", "context-initial", "search-progressive", "agent-context")
BASE = {"src/Compute.rs": b"pub fn Compute() {}\n", "src/doc.rs": b"// Compute\n",
        "src/noise.rs": b"pub fn Computed() {}\n"}
NEXT = {"src/Render.rs": b"pub fn Render() {}\n", "src/doc.rs": BASE["src/doc.rs"],
        "src/noise.rs": BASE["src/noise.rs"]}


def command(args, data=None, expected=0):
    result = subprocess.run(args, input=data, capture_output=True, timeout=60)
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
    assert result.returncode == expected, (args, expected, result.returncode, result.stdout[-2000:])
    return result


def corpus(oracle, pin, fmt):
    run = Path(command([oracle, "create-run", pin, "generations-" + fmt]).stdout.decode().strip())

    def git(*args, cwd="bare", data=None):
        return command([oracle, "run", pin, run, cwd, "--", *args], data).stdout.strip()

    git("init", "--quiet", "--bare", "--initial-branch=main", "--object-format=" + fmt, "bare", cwd=".")
    stream = bytearray()
    for n, (branch, files) in enumerate(((REF, BASE), ("refs/heads/next", NEXT)), 1):
        stream.extend(f"commit {branch}\nmark :{n}\ncommitter A <a@example.invalid> 172000000{n} +0000\n"
                      f"data 4\nstep\n".encode())
        if n == 2:
            stream.extend(b"from :1\ndeleteall\n")
        for path, body in files.items():
            stream.extend(f"M 100644 inline {path}\ndata {len(body)}\n".encode() + body + b"\n")
    git("fast-import", "--quiet", data=stream + b"done\n")
    return run / "work/bare", git("rev-parse", REF).decode(), git("rev-parse", "refs/heads/next").decode()


def pin_of(row):
    return {key: row[key] for key in ("index_token", "index_number")}


def activation(fg, root, fmt, tip, number):
    state = root / "progress"
    if number == 1:
        state.mkdir(mode=0o700)
    row = worker(fg, root / "node", fmt, state, "observed_current", init=number == 1)
    assert row["source_commit"] == tip and row["index_number"] == number, row
    return row


def worker(fg, node, fmt, state, outcome, *, init=False):
    result = command([fg, "index", "maintain", node, TENANT, REPOSITORY, fmt, state,
                      "init" if init else "resume", "1", "0", REF],
                     expected=1 if outcome in ("refused", "pending") else 0)
    row = json.loads(result.stdout)
    assert row["state"] == outcome and row["index_kind"] == "lexical", (outcome, row)
    assert row["repository_transaction_created"] is False and row["ref_hex"] == REF.encode().hex()
    assert not (state / "run.lock").exists()
    if outcome == "refused":
        assert b"CheckpointUnresolved" in result.stderr, result.stderr
    return row


def recovery(fg, root, fmt, before, after):
    # The scratch copy predates the new lexical publication but already has
    # the canonical branch update. Refuse the newer floor here, never rebuild.
    state, old = root / "progress", root / "before-activation"
    confirmed = (state / "checkpoint").read_bytes()
    worker(fg, old, fmt, state, "refused")
    assert (state / "checkpoint").read_bytes() == confirmed

    # Start an independent recovery reader at the original floor. Populate
    # its pending slot with the exact successor, never edit the confirmed one.
    recovery_state = root / "lost-reply"
    checkpoint = recovery_state / "checkpoint"
    header, row = checkpoint.read_text().splitlines()
    assert header.startswith("frankengit-index-worker-v2 ")
    ref, floor, number, pending, phase = row.split()
    assert (ref, "alg:2:" + floor, int(number), pending, phase) == (
        REF.encode().hex(), before["index_token"], before["index_number"], "-", "0")
    candidate = after["index_token"].removeprefix("alg:2:")
    interrupted = f"{header}\n{ref} {floor} {number} {candidate} 0\n".encode()
    checkpoint.write_bytes(interrupted)
    unresolved = worker(fg, old, fmt, recovery_state, "pending")
    assert unresolved["candidate_token"] == after["index_token"] and checkpoint.read_bytes() == interrupted
    recovered = worker(fg, root / "node", fmt, recovery_state, "recovered")
    assert pin_of(recovered) == pin_of(after) and checkpoint.read_bytes() == confirmed
    observed = worker(fg, root / "node", fmt, recovery_state, "observed_current")
    assert observed == after and checkpoint.read_bytes() == confirmed
    return {"floor": pin_of(before), "older_store": "CheckpointUnresolved",
            "pending": unresolved["candidate_token"], "recovered": pin_of(recovered),
            "observed_after_restart": pin_of(observed)}


def refuse(reply, status, code):
    actual, body = reply
    # Compare the entire error, including on a miss. No payload, labels,
    # counts or trailing progressive frame may accompany the refusal.
    expected = {"type": "source_error", "schema_version": 1, "code": code, "outcome_unknown": False}
    assert (actual, body) == (status, json.dumps(expected, separators=(",", ":")).encode()), (
        status, code, actual, body[:400])


def answer(reply):
    status, body = reply
    assert status == 200, (status, body[:400])
    return json.loads(body)


def validate(report, fmt, tip, lexical, symbols=None):
    vector = {"lexical": pin_of(lexical), "symbols": pin_of(symbols) if symbols else None}
    assert report["generation_vector"] == vector and report["object_format"] == fmt
    assert report["complete"] and report["read_only"] and report["transaction_created"] is False
    assert report["semantic_refinement"] is False and report["source_commit"] == tip
    assert report["authorization"]["principal"] == PRINCIPAL
    channels = [(report[k], lexical) for k in ("content", "path")]
    if symbols:
        assert report["symbols"]["state"] == "available"
        channels.append((report["symbols"]["result"], symbols))
    else:
        assert report["symbols"]["state"] == "not_requested"
    for channel, expected in channels:
        assert channel["source_commit"] == tip and pin_of(channel) == pin_of(expected)
        assert channel["snapshot_token"] == report["snapshot_token"] == expected["snapshot_token"]


# Navigation judgements are definition files, fixed independently of the hit
# list. A comment is a false positive. "display" should navigate to Render,
# but has no literal occurrence. Count the miss in recall and reciprocal rank.
JUDGEMENTS = (("Compute", "src/Compute.rs", ["src/Compute.rs", "src/doc.rs"]),
              ("Computed", "src/noise.rs", ["src/noise.rs"]),
              ("Render", "src/Render.rs", ["src/Render.rs"]),
              ("display", "src/Render.rs", []))


def lexical_quality(read, fmt, tip, lex, files):
    rows = []
    for text, target, expected in JUDGEMENTS:
        if target not in files:
            continue
        word = text.encode()
        result = answer(read(word, symbols=False))
        validate(result, fmt, tip, lex)
        hits = result["content"]["hits"]
        paths = [bytes.fromhex(row["path_hex"]).decode() for row in hits]
        assert paths == expected and result["content"]["returned_hits"] == len(paths), (text, expected, paths)
        for path, row in zip(paths, hits, strict=True):
            payload = files[path]
            assert row["blob"] == hashlib.new(fmt, b"blob %d\0" % len(payload) + payload).hexdigest()
            assert row["spans"] == [{"query_index": 0, "byte_offset": payload.index(word), "byte_length": len(word)}]
        rank = paths.index(target) + 1 if target in paths else None
        rows.append(dict(tip=tip, term=text, relevant=target, observed=paths, rank=rank))
    return rows


def check_packet(read, initial, pins, word, files, packets):
    # This API pins the authenticated head. It rejects a caller-selected
    # expected_commit, even when that commit happens to be current.
    fields = {k: v for k, v in pins.items() if k != "expected_commit"}
    fields.update(route="agent-context", expected_head=initial["snapshot_token"],
                  context_selection="context-weighted-rrf-q16-v1", context_max_files=1)
    path = f"src/{word.decode()}.rs"
    payload = files[path]
    blob = hashlib.new(initial["object_format"], b"blob %d\0" % len(payload) + payload).hexdigest()
    # Compute has a second, comment-only hit. Render is the complete twin.
    omitted = int(word == b"Compute")
    for mode in ({}, {"index_source": "current-native-v1"}):
        doc = answer(read(word, **fields, **mode))
        assert doc["read_only"] and doc["publication_authorized"] is False
        assert doc["sponsor"]["principal_id"] == PRINCIPAL
        evidence, packet = doc["retrieval_evidence"], doc["context_packet"]
        assert evidence["source"]["commit"] == initial["source_commit"]
        assert evidence["source"]["head"] == initial["snapshot_token"]
        if mode:
            assert evidence["index_source"] == mode["index_source"]
            assert evidence["current_source"]["commit"] == initial["source_commit"]
            assert evidence["profile"] == "agent-context-revalidated-evidence-v1"
        else:
            assert evidence["profile"] == "agent-context-evidence-v1"
        for channel, key in (("lexical", "lexical_generation"), ("symbols", "symbol_generation")):
            pin = initial["generation_vector"][channel]
            assert evidence[key] == {
                "number": str(pin["index_number"]), "token": pin["index_token"]}
        for channel in ("content_channel", "path_channel", "symbol_channel"):
            assert evidence[channel]["coverage_complete"] and not evidence[channel]["index_omissions"]
        assert doc["complete"] is evidence["complete"] is (omitted == 0)
        assert evidence["omitted_candidate_files"] == omitted
        assert evidence["candidate_files"] == evidence["ranking"]["candidate_files"] == 1 + omitted
        winner, = evidence["ranking"]["selected"]
        assert evidence["ranking"]["profile"] == fields["context_selection"]
        assert winner["score_q16"] == 2 * (65536 // 61) + 131072 // 61
        assert [(c["channel"], c["document_rank"], c["weight"]) for c in winner["contributions"]] == [
            ("content", 1, 1), ("path", 1, 1), ("symbol", 1, 2)]
        source, = doc["untrusted_sources"]
        file, = evidence["files"]
        assert packet["source_count"] == 1
        for item in (winner, source, file):
            assert bytes.fromhex(item["path_hex"]) == path.encode() and item["blob"] == blob
        assert source["byte_offset"] == 0 and bytes.fromhex(source["untrusted_bytes_hex"]) == payload
        for key in ("authorization_labels", "lineage_commitment"):
            assert source[key] == file[key] and source[key]
        # Independently reproduce the native commitment on this ASCII corpus.
        raw = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(b"frankengit/agent-context-evidence/v1\0" +
                                len(raw).to_bytes(8, "big") + raw).hexdigest()
        assert doc["evidence_commitment"] == digest and packet["omission_commitments"] == [digest]
        packets.append(dict(profile=evidence["profile"], commit=initial["source_commit"],
                            path=path, blob=blob, omitted=omitted, evidence_sha256=digest))
    refuse(read(word, **fields, context_max_source_bytes=1), 413, "resource_limit")


def joined(read, fmt, tip, lex, sym, word, files, packets):
    target = f"src/{word.decode()}.rs"
    pins = dict(expected_commit=tip, minimum_lexical_token=lex["index_token"],
                minimum_lexical_number=lex["index_number"], minimum_symbol_token=sym["index_token"],
                minimum_symbol_number=sym["index_number"])
    initial = answer(read(word, **pins))
    validate(initial, fmt, tip, lex, sym)
    declarations = initial["symbols"]["result"]["matches"]
    assert [bytes.fromhex(row["path_hex"]).decode() for row in declarations] == [target]
    assert bytes.fromhex(declarations[0]["name_hex"]) == word
    assert bytes.fromhex(declarations[0]["excerpt_hex"]) == b"pub fn " + word + b"() {}"
    assert answer(read(word, route="context-initial", **pins))["retrieval"] == initial
    current = answer(read(word, index_source="current-native-v1", **pins))
    validate(current, fmt, tip, lex, sym)
    check_packet(read, initial, pins, word, files, packets)

    for limits, phase in (({}, "Refined"), ({"context_max_source_bytes": 1}, "RefinementFailed")):
        status, data = read(word, route="search-progressive", **pins, **limits)
        assert status == 200, (status, data[:400])
        first, last = map(json.loads, data.splitlines())
        assert first == {"phase": "Initial", "answer": initial}
        assert last["phase"] == phase, last
        if limits:
            assert last == {"phase": "RefinementFailed", "code": "resource_limit"}
        else:
            assert last["answer"]["retrieval"] == initial
    return initial


def campaign(fg, oracle, pin, root, fmt):
    bare, first, next_tip = corpus(oracle, pin, fmt)
    scope = [root / "node", TENANT, REPOSITORY]
    command([fg, "init", *scope, fmt])
    imported = json.loads(command([fg, "import", *scope, PRINCIPAL, "generation", bare, "--json"]).stdout)
    lex = activation(fg, root, fmt, first, 1)
    symbol_cmd = [fg, "symbol-index", *scope, fmt, REF]
    sym = json.loads(command([*symbol_cmd, "build", "genesis"]).stdout)
    drains = []
    packets = []

    def observe(stage, run):
        responses = Counter()
        with listening(fg, scope, root, fmt, stage, credentials, maintain=False) as endpoint:
            def read(word, *, token=reader, **options):
                status, body = query(endpoint, token, fmt, word, **options)
                responses[status] += 1
                return status, body
            result = run(read)
        event = json.loads((root / (stage + ".out")).read_bytes().splitlines()[-1])
        assert event["type"] == "smart_http_drained"
        assert event["accepted"] == event["completed_transports"] + event["refused_transports"] == sum(responses.values())
        assert event["completed_transports"] == responses[200] > 0
        drains.append(dict(stage=stage, responses=responses, **event))
        return result

    with scoped_readers(root, imported["repository_incarnation_id"]) as (credentials, reader, restricted):
        def base(read):
            joined(read, fmt, first, lex, sym, b"Compute", BASE, packets)
            return lexical_quality(read, fmt, first, lex, BASE)
        judgements = observe("base", base)
        command([fg, "branch", "update", *scope, "--trusted-local", "--principal", PRINCIPAL,
                 "--idempotency-key", "advance", "--ref", REF, "--object-format", fmt,
                 "--expected-tip", first, "--target", next_tip])
        # Copy only after all processes have shut down. The two stores share
        # the same repository incarnation, authority and source commit.
        shutil.copytree(scope[0], root / "before-activation")
        shutil.copytree(root / "progress", root / "lost-reply")
        successor = activation(fg, root, fmt, next_tip, 2)
        replay = recovery(fg, root, fmt, lex, successor)

        def mixed(read):
            for route in ROUTES:
                for source in ({}, {"index_source": "current-native-v1"}):
                    refuse(read(b"Render", route=route, **source), 409, "symbol_index_stale")
            return lexical_quality(read, fmt, next_tip, successor, NEXT)
        judgements.extend(observe("mixed", mixed))

        next_sym = json.loads(command([*symbol_cmd, "refresh", sym["index_token"]]).stdout)
        assert next_sym["index_number"] == 2 and next_sym["index_token"] != sym["index_token"]
        assert successor["index_token"] != lex["index_token"]
        assert successor["snapshot_token"] != lex["snapshot_token"]

        def aligned(read):
            expected = joined(read, fmt, next_tip, successor, next_sym, b"Render", NEXT, packets)
            # The old declaration no longer exists. The remaining comment is
            # a real content hit, while "Absent" is empty in every channel.
            for word, paths in ((b"Compute", [b"src/doc.rs"]), (b"Absent", [])):
                result = answer(read(word))
                validate(result, fmt, next_tip, successor, next_sym)
                assert [bytes.fromhex(hit["path_hex"]) for hit in result["content"]["hits"]] == paths
                assert result["path"]["hits"] == result["symbols"]["result"]["matches"] == []
            for route in ROUTES:
                for word in (b"Render", b"Compute", b"Absent"):
                    refuse(read(word, token=restricted, route=route), 403, "forbidden")
                if route == "agent-context":
                    refuse(read(b"Render", route=route, expected_commit=first),
                           400, "unsupported_agent_context_precondition")
                    refuse(read(b"Render", route=route, expected_head=lex["snapshot_token"]),
                           409, "source_snapshot_moved")
                else:
                    refuse(read(b"Render", route=route, expected_commit=first), 409, "source_commit_moved")
                # Keep generation numbers fixed and cross the two real IDs.
                refuse(read(b"Render", route=route, minimum_lexical_number=2,
                            minimum_lexical_token=next_sym["index_token"]), 409, "index_checkpoint_unavailable")
                refuse(read(b"Render", route=route, minimum_symbol_number=2,
                            minimum_symbol_token=successor["index_token"]), 409, "index_checkpoint_unavailable")
            # Genuine ancestor floors are valid. They must not select old hits.
            ancestor = answer(read(b"Render", minimum_lexical_number=1, minimum_lexical_token=lex["index_token"],
                                   minimum_symbol_number=1, minimum_symbol_token=sym["index_token"]))
            # Establishing ancestry reads one additional predecessor record
            # for both lexical channels. No other field may change.
            extra = ancestor["content"]["generation_bytes_read"] - expected["content"]["generation_bytes_read"]
            assert extra > 0
            comparison = dict(expected)
            for channel in ("content", "path"):
                comparison[channel] = dict(expected[channel],
                                           generation_bytes_read=expected[channel]["generation_bytes_read"] + extra)
            assert ancestor == comparison
            return expected, extra

        selected, extra = observe("aligned", aligned)
        assert observe("restart", aligned) == (selected, extra)
        # Fresh runs have independent clocks and run IDs. Compare the actual
        # retrieval commitments in both modes across the restart instead.
        assert len(packets) == 6 and packets[2:4] == packets[4:]

    relevant = sum(row["rank"] is not None for row in judgements)
    returned = sum(len(row["observed"]) for row in judgements)
    return dict(format=fmt, seed=os.environ["FGE_SEED"], oracle=pin,
                interruption="replayed v2 pending record at persisted predecessor and successor",
                recovery=replay, source=[first, next_tip], generation_vector=selected["generation_vector"],
                ancestor_bytes_per_lexical_channel=extra,
                quality={"task": "definition navigation, lexical content only, one relevant file per query",
                         "queries": judgements, "returned": returned, "relevant_returned": relevant,
                         "precision": relevant / returned, "recall": relevant / len(judgements),
                         "mrr": sum(1 / r["rank"] for r in judgements if r["rank"]) / len(judgements)},
                agent_packets=packets, listeners=drains)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("the search generation campaign requires Python assertions")
    binary, oracle_path, oracle_pin, directory, algorithm, output = sys.argv[1:]
    work = Path(directory)
    work.mkdir(mode=0o700)
    try:
        report = campaign(binary, oracle_path, oracle_pin, work, algorithm)
    except Exception:
        print("Generation fixture:", sorted(p.name for p in work.iterdir()), file=sys.stderr)
        for log in sorted(work.glob("*.err")):
            print(log.name, *log.read_text(errors="replace").splitlines()[-50:], sep="\n", file=sys.stderr)
        raise
    Path(output).write_text(json.dumps(report, sort_keys=True) + "\n")
    print(json.dumps(report), flush=True)
