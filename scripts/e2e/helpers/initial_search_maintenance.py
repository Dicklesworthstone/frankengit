"""Drive the dual index controller through the actual HTTP server lifecycle."""
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode, urlsplit

TENANT = "c1" * 16
REPOSITORY = "c2" * 16
PRINCIPAL = "c3" * 16
AGENT = "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)"
UNICODE = "unicode-word-postings-v1"


@contextlib.contextmanager
def listening(binary, scope, work, fmt, mode, credentials, *, receive=False, token_profile=None,
              maintain=True):
    stop = work / (mode + ".stop")
    out = work / (mode + ".out")
    err = work / (mode + ".err")
    args = [binary, "serve-http", *scope, "127.0.0.1:0", "--trusted-local", "--credentials-file", credentials,
            "--allow-source", "--continuous", "--stop-file", stop]
    # Generation tests open a read-only listener so the background worker
    # cannot repair a deliberately stale index before the query arrives.
    if maintain:
        args.extend(["--index-profile", "both", "--index-format", fmt, "--index-state", mode,
                     "--index-state-dir", work / "lexical", "--index-symbol-state-dir", work / "symbols",
                     "--index-ref", "refs/heads/main", "--index-interval-secs", "1"])
    if token_profile is not None:
        args.extend(["--index-token-profile", token_profile])
    if receive:
        args.extend(["--allow-receive", "--receive-max-blob-mib", "64", "--session-timeout-secs", "120"])
    with out.open("xb") as stdout, err.open("xb") as stderr:
        server = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if server.poll() is not None:
                    raise RuntimeError(err.read_text(errors="replace"))
                rows = (json.loads(line) for line in out.read_bytes().splitlines() if line.endswith(b"}"))
                ready = next((row for row in rows if row.get("type") == "smart_http_listening"), None)
                if ready:
                    endpoint = urlsplit(ready["url"])
                    assert endpoint.scheme == "http" and endpoint.hostname == "127.0.0.1"
                    assert endpoint.path == "/" + REPOSITORY + ".git"
                    yield endpoint
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("HTTP readiness")
        finally:
            stop.touch()
            try:
                code = server.wait(timeout=40)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                raise
            if code and sys.exc_info()[0] is None:
                raise RuntimeError(f"HTTP exit {code}: {err.read_text(errors='replace')}")
    if maintain:
        for name in ("lexical", "symbols"):
            assert (work / name / "checkpoint").is_file()
            assert not (work / name / "run.lock").exists()
    events = (json.loads(line) for line in out.read_bytes().splitlines() if line.strip())
    assert sum(event.get("type") == "smart_http_drained" for event in events) == 1


def query(endpoint, token, fmt, word, *, route="search-initial", symbols=True, **limits):
    selection = {"symbol_name_hex": word.hex(), "symbol_policy": "required"} if symbols else {}
    body = urlencode({"ref": "refs/heads/main", "object_format": fmt, "term_hex": word.hex(),
                      **selection, **limits})
    connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=10)
    try:
        connection.request("POST", endpoint.path + "/api/v1/source/" + route, body,
                           {"Authorization": "Bearer " + token, "User-Agent": AGENT,
                            "Content-Type": "application/x-www-form-urlencoded"})
        response = connection.getresponse()
        if route == "search-progressive" and response.status == 200:
            assert response.getheader("Content-Type") == "application/x-ndjson"
            assert response.getheader("Connection").lower() == "close"
            assert response.getheader("Cache-Control") == "no-store"
            assert response.getheader("Vary") == "Authorization"
            first, terminal, end = response.readline(), response.readline(), response.readline()
            assert first.endswith(b"\n") and terminal.endswith(b"\n") and end == b""
            return response.status, first + terminal
        return response.status, response.read()
    finally:
        connection.close()


def current(endpoint, token, fmt, word, expected_tip):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        status, body = query(endpoint, token, fmt, word)
        if status == 200:
            result = json.loads(body)
            assert result["complete"] and result["source_commit"] == expected_tip
            assert result["symbols"]["state"] == "available"
            assert result["content"]["hits"] and result["symbols"]["result"]["matches"]
            for row in result["symbols"]["result"]["matches"]:
                assert bytes.fromhex(row["name_hex"]) == word
                assert bytes.fromhex(row["path_hex"]).endswith(word + b".rs")
            assert result["authorization"]["host"] == "http-repository-read-credential"
            assert result["authorization"]["principal"] == PRINCIPAL
            assert not result["authorization"]["reusable_capability"]
            return result
        if status != 409:
            raise AssertionError((status, body[:500]))
        time.sleep(0.10)
    raise TimeoutError((status, body[:500]))


def check_maintenance(work, mode, result, *, token_profile=None):
    """Match the worker's exact observation, including a no-op after restart."""
    expected = {"lexical": result["content"], "symbols": result["symbols"]["result"]}
    # On resume the previous index is immediately readable. Wait for the
    # workers' own observations before asking the server to drain.
    deadline = time.monotonic() + 30
    while True:
        seen = set()
        for line in (work / (mode + ".err")).read_bytes().splitlines(keepends=True):
            if not line.startswith(b'{"type":"index_maintenance"') or not line.endswith(b"\n"):
                continue
            row = json.loads(line)
            if row["state"] != "observed_current" or row["source_commit"] != result["source_commit"]:
                continue
            kind = row["index_kind"]
            part = expected[kind]
            assert row["repository_transaction_created"] is False
            assert row["snapshot_token"] == result["snapshot_token"]
            assert row["index_token"] == part["index_token"]
            assert row["index_number"] == int(part["index_number"])
            assert "omissions" not in row
            unicode_lexical = kind == "lexical" and token_profile == UNICODE
            if unicode_lexical:
                assert row.get("token_profile") == part["token_profile"] == UNICODE, (mode, kind, row)
                assert row["schema_version"] == part["schema_version"] == (4 if part.get("coverage_complete") is False else 3)
            else:
                assert "token_profile" not in row
            if part.get("coverage_complete") is False:
                assert row.get("coverage_complete") is False and row["schema_version"] == (4 if unicode_lexical else 2), (mode, kind, row)
                for key in ("omitted_files", "omitted_source_bytes"):
                    assert type(row[key]) is int and row[key] == int(part[key])
            else:
                assert not {"coverage_complete", "omitted_files", "omitted_source_bytes"} & row.keys()
                if not unicode_lexical:
                    assert "schema_version" not in row
            seen.add(kind)
        if seen == expected.keys():
            return
        if time.monotonic() >= deadline:
            raise TimeoutError((mode, "missing current index observation", expected.keys() - seen))
        time.sleep(0.05)


@contextlib.contextmanager
def scoped_readers(work, incarnation):
    reader, restricted = secrets.token_hex(32), secrets.token_hex(32)
    with tempfile.TemporaryDirectory(dir=work) as private:
        credentials = Path(private) / "credentials"
        grants = [(hashlib.sha256(value.encode()).hexdigest(), actor, grant) for value, actor, grant in
                  [(reader, PRINCIPAL, "read"), (restricted, "c4" * 16, "pulls-read")]]
        with os.fdopen(os.open(credentials, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            stream.write(f"frankengit-http-credentials-v1 {TENANT} {REPOSITORY} {incarnation}\n")
            for digest, actor, grant in sorted(grants):
                stream.write(f"{digest} {actor} {grant}\n")
        yield credentials, reader, restricted


def main():
    binary, output, fmt, bare, original, updated = sys.argv[1:]
    work = Path(output)
    work.mkdir(mode=0o700)
    for directory in ("lexical", "symbols"):
        (work / directory).mkdir(mode=0o700)
    scope = [work / "node", TENANT, REPOSITORY]

    def fg(*args):
        subprocess.run([binary, *args], check=True, timeout=60)

    fg("init", *scope, fmt)
    imported = subprocess.run([binary, "import", *scope, PRINCIPAL, "initial-serving", bare, "--json"],
                              check=True, stdout=subprocess.PIPE, timeout=60)
    incarnation = json.loads(imported.stdout)["repository_incarnation_id"]
    with scoped_readers(work, incarnation) as (credentials, reader, restricted):
        with listening(binary, scope, work, fmt, "init", credentials) as endpoint:
            first = current(endpoint, reader, fmt, b"Thing", original)
            check_maintenance(work, "init", first)
        fg("branch", "update", *scope, "--trusted-local", "--principal", PRINCIPAL,
           "--idempotency-key", "search-next", "--ref", "refs/heads/main", "--object-format", fmt,
           "--expected-tip", original, "--target", updated)
        with listening(binary, scope, work, fmt, "resume", credentials) as endpoint:
            status, denied = query(endpoint, restricted, fmt, b"NextThing")
            assert status == 403 and b"authorization_label" not in denied
            second = current(endpoint, reader, fmt, b"NextThing", updated)
            check_maintenance(work, "resume", second)
            def progressive(token, word=b"NextThing", **limits):
                return query(endpoint, token, fmt, word, route="search-progressive", **limits)
            status, ranked_body = progressive(reader)
            assert status == 200, (status, ranked_body)
            initial, refined = map(json.loads, ranked_body.splitlines())
            assert initial == {"phase": "Initial", "answer": second}
            assert refined["phase"] == "Refined" and refined["answer"]["retrieval"] == second
            status, limited_body = progressive(reader, context_max_source_bytes=1)
            assert status == 200
            kept, oversized = map(json.loads, limited_body.splitlines())
            assert kept == initial and oversized == {"phase": "RefinementFailed", "code": "resource_limit"}, oversized
            # A single selected file exceeds its one-byte read allowance. For
            # several selected files the same budget gives a zero-byte share.
            original_hits = current(endpoint, reader, fmt, b"Thing", updated)
            status, exhausted_body = progressive(reader, b"Thing", context_max_source_bytes=1)
            assert status == 200
            saved_initial, failed = map(json.loads, exhausted_body.splitlines())
            assert saved_initial == {"phase": "Initial", "answer": original_hits}
            assert failed == {"phase": "RefinementFailed", "code": "resource_limit"}
            denied_status, denied_body = progressive(restricted)
            early_status, early_body = progressive(reader, max_work=32)
            assert denied_status == 403 and early_status == 413
            for refused in (denied_body, early_body):
                assert b'"phase"' not in refused and b'authorization_label' not in refused
        assert first["snapshot_token"] != second["snapshot_token"]
        assert first["content"]["index_token"] != second["content"]["index_token"]
        assert first["symbols"]["result"]["index_token"] != second["symbols"]["result"]["index_token"]
    print(json.dumps({"format": fmt, "initial_tip": original, "resumed_tip": updated,
                      "reader": 200, "restricted_reader": denied_status, "progressive": ["Initial", "Refined", "RefinementFailed"], "controllers_drained": 2}))


def check_current_unicode(binary, scope, fmt, ref, published, page):
    """The agent-facing reader must agree with the pinned writer, including partial coverage."""
    result = subprocess.run([
        binary, "search", "--indexed-current", *scope, ref, "--trusted-local", "--object-format", fmt,
        "--term", "İSTANBUL", "--token-profile", "unicode-word-postings-v1",
        "--expected-head", published["snapshot_token"], "--expected-commit", published["source_commit"],
        "--generation", published["index_token"], "--generation-number", str(published["index_number"]),
    ], stdout=subprocess.PIPE, timeout=60)
    # The page is complete but the omitted file prevents a complete answer.
    assert result.returncode == 3, result.returncode
    answer = json.loads(result.stdout)
    assert answer["complete"] and not answer["coverage_complete"]
    assert answer["node_closed"] and not answer["index_changed"] and not answer["repository_changed"]
    assert answer["generation"]["token"] == page["index_token"]
    assert answer["omissions"] == page["omissions"]
    indexed, = answer["hits"]
    direct, = page["hits"]
    assert indexed["blob"] == direct["blob"]
    assert indexed["spans"] == [{"query_index": 0, "byte_offset": 26, "byte_length": 9}]


def check_unicode_worker(binary, scope, fmt, ref, private, page):
    """Observe the exact migrated head, then prove a missing selector cannot reset progress."""
    selector = ["--token-profile", UNICODE]
    for flags, name in (([], "inherit"), (selector, "pinned")):
        state = private / name
        state.mkdir(mode=0o700)
        def command(options, mode):
            return [binary, "index", "maintain", *options, *scope, fmt, state, mode, "1", "0", ref,
                    "--pack-max-blob-mib", "64"]

        for mode in ("init", "resume"):
            row = json.loads(subprocess.check_output(command(flags, mode), timeout=60))
            assert row["type"] == "index_maintenance" and row["state"] == "observed_current"
            assert row["index_kind"] == "lexical" and row["ref_hex"] == ref.encode().hex()
            assert row["repository_transaction_created"] is False and "omissions" not in row
            for key in ("source_commit", "snapshot_token", "index_token", "index_number",
                        "omitted_files", "omitted_source_bytes", "coverage_complete",
                        "schema_version", "token_profile"):
                assert row.get(key) == page[key], (name, mode, key, row.get(key), page[key])
            assert not (state / "run.lock").exists()
            if mode == "init" and flags:
                saved = (state / "checkpoint").read_bytes()
                conflict = subprocess.run(command([], "resume"), capture_output=True, timeout=60)
                assert conflict.returncode == 1 and not conflict.stdout
                assert b"progress namespace mismatch" in conflict.stderr, conflict.stderr
                assert (state / "checkpoint").read_bytes() == saved
                assert not (state / "run.lock").exists()


def writer_receipts(binary, scope, fmt, ref, private, predecessors):
    """After both workers stop, compare each direct publication with its own query."""
    source = [*scope, fmt, ref]

    def run(*args):
        return json.loads(subprocess.check_output([binary, *args], timeout=60))

    lexical = predecessors[0]
    for kind, channel, previous in (("index", "content", lexical),
                                    ("symbol-index", "exact", predecessors[1])):
        for action in ("refresh", "build"):
            published = run(kind, *source, action, previous, "--pack-max-blob-mib", "64")
            previous = published["index_token"]
            yield kind, action, published, run(kind, *source, "query", channel, "NextNeedle")
        if kind == "index":
            lexical = previous

    union = [*source, "--trusted-local", "--prefix", "src"]
    predecessor = []
    for action in ("build", "refresh"):
        published = run("index", "scope", action, *union, *predecessor,
                        "--candidate-file", private / action, "--pack-max-blob-mib", "64")
        predecessor = ["--predecessor-token", published["index_token"]]
        yield "scope", action, published, run("index", "scope", "search", *union, "--term", "NextNeedle")

    # Migrate each head independently. Hold the original input and omissions
    # fixed across the rebuild and the subsequent reuse of Unicode postings.
    profile = ["--token-profile", "unicode-word-postings-v1"]
    for action in ("build", "refresh"):
        published = run("index", *source, action, lexical, *(profile if action == "build" else []),
                        "--pack-max-blob-mib", "64")
        assert published["index_token"] != lexical
        lexical = published["index_token"]
        page = run("index", *source, "query", "content", "İSTANBUL", *profile)
        check_current_unicode(binary, scope, fmt, ref, published, page)
        yield "index-unicode", action, published, page

    check_unicode_worker(binary, scope, fmt, ref, private, page)

    for action in ("build", "refresh"):
        published = run("index", "scope", action, *union, *predecessor,
                        "--candidate-file", private / ("unicode-" + action),
                        "--pack-max-blob-mib", "64", *(profile if action == "build" else []))
        assert published["index_token"] != predecessor[1]
        predecessor = ["--predecessor-token", published["index_token"]]
        query = ["index", "scope", "search", *union, "--index-token", published["index_token"],
                 "--index-number", published["index_number"]]
        # This word exists under both tokenizers. Only the profile differs.
        refused = subprocess.run([binary, *query, "--term", "NextNeedle"], capture_output=True, timeout=60)
        assert refused.returncode == 1 and not refused.stdout and b"token profile mismatch" in refused.stderr, refused
        matched = run(*query, "--term", "NextNeedle", *profile)
        page = run(*query, "--term", "İSTANBUL", *profile)
        assert matched["index_token"] == page["index_token"]
        assert [r["blob"] for r in matched["hits"]] == [r["blob"] for r in page["hits"]]
        span, = page["hits"][0]["spans"]
        assert int(span["byte_offset"]) == len(b"pub fn NextNeedle() {}\n// ")
        assert int(span["byte_length"]) == len("İSTANBUL".encode())
        assert page["page_complete"] and not page["complete_within_scope"]
        yield "scope-unicode", action, published, page


def oversized(binary, work, fmt, git):
    """frankengit-v3wo: exercise the actual receive and automatic maintenance path."""
    from active_repo_index import isolated_env, remote_git

    work.mkdir(mode=0o700)
    for name in ("lexical", "symbols"):
        (work / name).mkdir(mode=0o700)
    scope = [work / "node", TENANT, REPOSITORY]
    subprocess.run([binary, "init", *scope, fmt], check=True, timeout=60)
    header = subprocess.check_output([binary, "serve-http", *scope, "127.0.0.1:0",
                                      "--trusted-local", "--print-credentials-header"], timeout=60).strip()
    token = secrets.token_hex(32)
    grant = f"{hashlib.sha256(token.encode()).hexdigest()} {PRINCIPAL} read,receive"
    ref = "refs/heads/main"
    # Match the observed Asupersync ledger size with synthetic content. The
    # .rs suffix exercises the same per-file bound in both indexing workers.
    large_bytes = 48_666_137
    many = b"pub fn repeated() {}\n" * 20_001
    observations = []
    with tempfile.TemporaryDirectory(dir=work) as private:
        root = Path(private)
        credentials = root / "credentials"
        with os.fdopen(os.open(credentials, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(header + b"\n" + grant.encode() + b"\n")
        client = root / "client"
        env = isolated_env(root / "home")
        env.update(GIT_ALLOW_PROTOCOL="http", GIT_EXEC_PATH=str(git.parents[1] / "libexec/git-core"))
        subprocess.run([git, "init", "--bare", "--quiet", "--template=", "--initial-branch=main",
                        "--object-format=" + fmt, client], env=env, check=True, timeout=30)

        def publish(endpoint, word, parent=None):
            body = bytearray(f"commit {ref}\ncommitter A <a@example.invalid> 1700000000 +0000\ndata 1\nm\n".encode())
            if parent:
                body.extend(f"from {parent}\n".encode())
            else:
                body.extend(f"M 100644 inline src/big.rs\ndata {large_bytes}\n".encode())
                body.extend(b"x" * large_bytes)
                body.extend(f"\nM 100644 inline src/many.rs\ndata {len(many)}\n".encode() + many + b"\n")
            good = b"pub fn " + word + b"() {}\n// " + "İSTANBUL\n".encode()
            body.extend(f"M 100644 inline src/good.rs\ndata {len(good)}\n".encode() + good + b"\n\ndone\n")
            subprocess.run([git, "fast-import", "--quiet"], cwd=client, env=env, input=body, check=True, timeout=60)
            ids = subprocess.check_output([git, "rev-parse", ref, ref + ":src/good.rs", ref + ":src/big.rs",
                                           ref + ":src/many.rs"], cwd=client, env=env, timeout=30).decode().splitlines()
            remote_git(str(git), env, token, ["push", "--quiet", endpoint.geturl(), ref + ":" + ref],
                       cwd=client, idempotency_key="oversized-" + word.decode())
            return ids

        def observe(endpoint, word, ids, generation, mode):
            tip, good, big, many = ids
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                status, raw = query(endpoint, token, fmt, word)
                if status == 200:
                    break
                assert status == 409, status
                time.sleep(0.2)
            else:
                raise TimeoutError(f"both indexes did not reach {tip}")
            result = json.loads(raw)
            assert result["source_commit"] == tip and result["complete"] is False
            assert result["symbols"]["state"] == "available"
            content, symbols = result["content"], result["symbols"]["result"]
            for part, key in ((content, "hits"), (symbols, "matches")):
                assert part["source_commit"] == tip and part["coverage_complete"] is False
                assert int(part["index_number"]) == generation
                hit, = part[key]
                assert hit["blob"] == good and bytes.fromhex(hit["path_hex"]) == b"src/good.rs"
                omitted = part["omissions"][0]
                assert omitted["blob"] == big and bytes.fromhex(omitted["path_hex"]) == b"src/big.rs"
                assert omitted["reason"] == "file_bytes" and int(omitted["source_bytes"]) == large_bytes
                assert int(omitted["limit"]) == 8 * 1024 * 1024
            assert len(content["omissions"]) == 1
            _, declarations = symbols["omissions"]
            assert declarations["blob"] == many and bytes.fromhex(declarations["path_hex"]) == b"src/many.rs"
            assert declarations["reason"] == "declaration_limit" and int(declarations["limit"]) == 20_000
            # The declaration ceiling applies to just one channel. Its sibling
            # still indexes this file, and no partial symbol table leaks through.
            status, raw = query(endpoint, token, fmt, b"repeated")
            assert status == 200, status
            repeated = json.loads(raw)
            assert repeated["source_commit"] == tip and repeated["complete"] is False
            assert repeated["content"]["index_token"] == content["index_token"]
            assert repeated["symbols"]["result"]["index_token"] == symbols["index_token"]
            hit, = repeated["content"]["hits"]
            assert hit["blob"] == many and bytes.fromhex(hit["path_hex"]) == b"src/many.rs"
            assert repeated["symbols"]["result"]["matches"] == []
            check_maintenance(work, mode, result)
            observations.append({"tip": tip, "lexical_generation": content["index_number"],
                                 "symbol_generation": symbols["index_number"],
                                 "declaration_limited_content_hit": hit["blob"],
                                 "lexical_omissions": [row["reason"] for row in content["omissions"]],
                                 "symbol_omissions": [row["reason"] for row in symbols["omissions"]]})
            return content["index_token"], symbols["index_token"]

        with listening(binary, scope, work, fmt, "init", credentials, receive=True) as endpoint:
            first = publish(endpoint, b"Needle")
            original = observe(endpoint, b"Needle", first, 1, "init")
            second = publish(endpoint, b"NextNeedle", first[0])
            changed = observe(endpoint, b"NextNeedle", second, 2, "init")
            assert all(old != new for old, new in zip(original, changed, strict=True))
        with listening(binary, scope, work, fmt, "resume", credentials, receive=True) as endpoint:
            resumed = observe(endpoint, b"NextNeedle", second, 2, "resume")
            assert resumed == changed
        writers = []
        for kind, action, published, page in writer_receipts(binary, scope, fmt, ref, root, resumed):
            assert published["source_commit"] == page["source_commit"] == second[0]
            assert published["index_token"] == page["index_token"]
            assert published.get("coverage_complete") is False, (kind, action, published)
            assert page["coverage_complete"] is False
            if kind in ("scope-unicode", "index-unicode"):
                assert published["schema_version"] == page["schema_version"] == 4, (
                    kind, action, published["schema_version"], page["schema_version"])
                assert published["token_profile"] == page["token_profile"] == "unicode-word-postings-v1"
                assert page["index_profile"] == "unicode-word-postings-omissions-v1"
                if action == "refresh":
                    assert int(published["reused_documents"]) == 2 and int(published["rebuilt_documents"]) == 0
                hit, = page["hits"]
                assert hit["blob"] == second[1] and bytes.fromhex(hit["path_hex"]) == b"src/good.rs"
            else:
                assert published["schema_version"] == 2
            expected = [second[2], second[3]] if kind == "symbol-index" else [second[2]]
            assert [row["blob"] for row in page["omissions"]] == expected
            for key in ("omitted_files", "omitted_source_bytes"):
                assert published[key] == page[key]
            assert int(published["omitted_files"]) == len(expected)
            assert int(published["omitted_source_bytes"]) == large_bytes + (len(many) if kind == "symbol-index" else 0)
            writers.append([kind, action, published["index_token"], published["omitted_files"]])
        assert len(writers) == 10

        # After the explicit rebuild, let a pinned HTTP worker refresh the
        # migrated lexical head alongside its independent symbol predecessor.
        migrated = work / "unicode"
        migrated.mkdir(mode=0o700)
        for name in ("lexical", "symbols"):
            (migrated / name).mkdir(mode=0o700)

        def unicode_result(endpoint, mode, word, ids):
            tip, good, big, many_blob = ids
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                status, raw = query(endpoint, token, fmt, "İSTANBUL".encode(),
                                    token_profile=UNICODE, symbol_name_hex=word.hex())
                if status == 200:
                    break
                assert status == 409, (status, raw[:160])
                time.sleep(0.2)
            else:
                raise TimeoutError(f"Unicode maintenance did not reach {tip}")
            result = json.loads(raw)
            assert result["schema_version"] == 2 and result["token_profile"] == UNICODE
            assert result["source_commit"] == tip and result["complete"] is False
            content, path, symbols = result["content"], result["path"], result["symbols"]["result"]
            assert content["index_token"] == path["index_token"]
            assert content["omissions"] == path["omissions"]
            assert [o["blob"] for o in content["omissions"]] == [big]
            assert [o["blob"] for o in symbols["omissions"]] == [big, many_blob]
            hit, = content["hits"]
            declaration, = symbols["matches"]
            assert hit["blob"] == declaration["blob"] == good
            assert bytes.fromhex(declaration["name_hex"]) == word
            assert hit["spans"] == [{"query_index": 0, "byte_offset": 26, "byte_length": 9}]
            status, raw = query(endpoint, token, fmt, word)
            assert status == 400 and json.loads(raw)["code"] == "invalid_index_query"
            check_maintenance(migrated, mode, result, token_profile=UNICODE)
            return content["index_token"], symbols["index_token"]

        with listening(binary, scope, migrated, fmt, "init", credentials, receive=True,
                       token_profile=UNICODE) as endpoint:
            previous = unicode_result(endpoint, "init", b"NextNeedle", second)
            assert previous == tuple(next(token_id for kind, _, token_id, _ in reversed(writers)
                                          if kind == owner) for owner in ("index-unicode", "symbol-index"))
            third = publish(endpoint, b"MoreNeedle", second[0])
            advanced = unicode_result(endpoint, "init", b"MoreNeedle", third)
            assert all(old != new for old, new in zip(previous, advanced, strict=True))
        with listening(binary, scope, migrated, fmt, "resume", credentials, receive=True,
                       token_profile=UNICODE) as endpoint:
            assert unicode_result(endpoint, "resume", b"MoreNeedle", third) == advanced
    print(json.dumps({"format": fmt, "large_bytes": large_bytes, "observations": observations, "writers": writers,
                      "unicode_tip": third[0], "unicode_refresh": advanced}))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("index maintenance checks require Python assertions")
    if sys.argv[1] == "--oversized":
        oversized(sys.argv[2], Path(sys.argv[3]), sys.argv[4], Path(sys.argv[5]))
    else:
        main()
