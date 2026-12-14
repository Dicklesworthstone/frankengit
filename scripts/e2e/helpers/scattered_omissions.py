"""Compare cold and incremental native lexical generations on one stock Git tree."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

# The suite starts Python in isolated mode, without the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "oracle"))
from git_capture import GitOracle

REF = "refs/heads/main"
TENANT, REPO, OWNER = "11" * 16, "22" * 16, "44" * 16
UNICODE = "unicode-word-postings-v1"


def corpus(word):
    # One verified blob, charged independently at every path. Each .txt
    # sorts between the same-numbered .rs and its following neighbour.
    big = b"".join(f"w{i:05} ".encode() for i in range(32769))
    data = bytearray(f"blob\nmark :1\ndata {len(big)}\n".encode() + big + b"\n")
    for n in range(2):
        data.extend(f"commit {REF}\ncommitter Test <test@example.invalid> "
                    f"{1700000000 + n} +0000\ndata 1\nm\n".encode())
        if n == 0:
            for i in range(400):
                content = f"{word}{i // 100} marker{i:03}".encode()
                data.extend(f"M 100644 inline src/{i:03}.rs\ndata {len(content)}\n".encode())
                data.extend(content + b"\n")
        else:
            for i in range(300):
                data.extend(f"M 100644 :1 src/{i:03}.txt\n".encode())
        data.extend(b"\n")
    return bytes(data + b"done\n"), len(big)


def segments(node):
    """Read the derived-store frames, including the full namespace-scoped key."""
    found = {}
    prefix = b"fgit-lexical/v1/"
    # Tenant, repository, incarnation, object format precede the payload kind.
    kind = len(prefix) + 3 * 16 + 1
    for path in (node / "derived-index-store/bodies").rglob("*.fgitidx"):
        raw = path.read_bytes()
        assert raw[:8] == b"FGIDX01\0" and hashlib.sha256(raw[:-32]).digest() == raw[-32:], path
        end = 12 + int.from_bytes(raw[8:12], "big")
        key, body = raw[12:end], raw[end + 4:-32]
        assert hashlib.sha256(key).hexdigest() == path.stem and key.startswith(prefix), path
        assert len(body) == int.from_bytes(raw[end:end + 4], "big"), path
        if key.startswith(b"segment/", kind):
            assert key not in found, path
            found[key] = body
    return found


def check(fg, oracle, work, fmt, profile):
    unicode_words = profile == "unicode"
    flags = ["--token-profile", UNICODE] if unicode_words else []
    word = "İSTANBUL" if unicode_words else "group"
    query_word = "i\u0307stanbul" if unicode_words else "group"
    source = oracle.work / "source"
    env = dict(HOME=str(work), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="", LC_ALL="C",
               PATH="/usr/bin:/bin")

    def run(*args):
        return subprocess.check_output(args, cwd=work, env=env, timeout=360)

    def stock(*args, data=b""):
        return oracle.git(*args, cwd="source", input_bytes=data).strip()

    oracle.git("init", "--quiet", "--bare", "-b", "main", "--object-format=" + fmt, "source")
    stream, size = corpus(word)
    stock("fast-import", "--quiet", "--done", data=stream)
    stock("fsck", "--strict", "--no-dangling")
    base, tip = [stock("rev-parse", rev).decode() for rev in (REF + "^", REF)]

    def inventory(commit):
        hits, omitted = [], []
        sizes = {b".rs": 0, b".txt": 0}
        for position, row in enumerate(stock("ls-tree", "-r", "-l", commit).splitlines(), 1):
            mode, kind, oid, length, path = row.split()
            assert mode == b"100644" and kind == b"blob"
            entry = dict(path_hex=path.hex(), blob=oid.decode())
            if path.endswith(b".rs"):
                sizes[b".rs"] += int(length)
                hits.append(dict(entry, document_id=position))
            else:
                assert path.endswith(b".txt") and int(length) == size
                sizes[b".txt"] += int(length)
                omitted.append(dict(entry, source_bytes=size, reason="segment_terms", limit=32768))
        assert len(hits) == 400 and len(omitted) == (0 if commit == base else 300)
        return hits, omitted, sizes

    def query(node, commit, receipt):
        hits, omitted, sizes = inventory(commit)
        assert receipt["source_commit"] == commit and receipt["repository_transaction_created"] is False
        assert "omissions" not in receipt
        schema = (3 if unicode_words else 1) + bool(omitted)
        assert receipt.get("schema_version", 1) == schema
        if unicode_words:
            assert receipt["token_profile"] == UNICODE
        if receipt["type"] == "index_refresh":
            assert receipt["reused_source_bytes"] == sizes[b".rs"]
            assert receipt["rebuilt_source_bytes"] == sizes[b".txt"]
            assert 0 < receipt["build_work_bytes"] <= 3 * sum(sizes.values())
        if omitted:
            assert receipt["coverage_complete"] is False and receipt["omitted_files"] == 300
            assert receipt["omitted_source_bytes"] == 300 * size
        else:
            assert not {"coverage_complete", "omitted_files", "omitted_source_bytes"} & receipt.keys()
        # Four disjoint groups at the native CLI page limit, then a word
        # that occurs exclusively in the omitted files. Reopen on every read.
        for group in range(5):
            term = query_word + str(group) if group < 4 else "w00001"
            page = index(node, "query", "content", term, *flags)
            assert page["complete"] and page["read_only"] and page["next_after"] is None
            assert page["hits"] == hits[group * 100:(group + 1) * 100], term
            assert page.get("omissions", []) == omitted, term
            for key in ("source_commit", "snapshot_token", "index_token", "index_number",
                        "schema_version", "token_profile", "coverage_complete",
                        "omitted_files", "omitted_source_bytes"):
                assert page.get(key) == receipt.get(key), (term, key)
        return receipt["index_token"]

    def index(node, *args):
        return json.loads(run(fg, "--timeout-secs", "300", "index", node, TENANT, REPO, fmt, REF, *args))

    def load(node, label, *mapping):
        run(fg, "import", node, TENANT, REPO, OWNER, label, source, *mapping)

    refresh, cold = work / "refresh", work / "cold"
    run(fg, "init", refresh, TENANT, REPO, fmt)
    # Fork only the closed, empty node. Both encodings bind the incarnation.
    shutil.copytree(refresh, cold)
    stock("update-ref", REF, base, tip)
    load(refresh, "before")
    previous = query(refresh, base, index(refresh, "build", "genesis", *flags))
    plain = segments(refresh)
    assert len(plain) == 1
    stock("update-ref", REF, tip, base)
    load(refresh, "after", "--map", REF, REF, base)
    updated = index(refresh, "refresh", previous)  # inherits the predecessor's profile
    assert updated["type"] == "index_refresh" and query(refresh, tip, updated) != previous
    assert updated["reused_documents"] == 400 and updated["rebuilt_documents"] == 300
    changed = {k: v for k, v in segments(refresh).items() if k not in plain}
    load(cold, "after")
    query(cold, tip, index(cold, "build", "genesis", *flags))
    assert len(changed) == 1 and changed == segments(cold), "full and refreshed segment bytes"
    key, body = next(iter(changed.items()))
    return dict(format=fmt, profile=profile, base=base, tip=tip, git_pin=oracle.pin,
                input_sha256=hashlib.sha256(stream).hexdigest(),
                key_sha256=hashlib.sha256(key).hexdigest(), segment_sha256=hashlib.sha256(body).hexdigest(),
                segment_bytes=len(body), refresh=updated)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Python assertions required")
    binary, pin, root, fmt, profile = sys.argv[1:]
    oracle = GitOracle(f"scattered-{fmt}-{profile}", pin=pin)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        result = check(Path(binary).resolve(strict=True), oracle, Path(tmp).resolve(), fmt, profile)
    with (Path(root) / f"{fmt}-{profile}.json").open("x") as out:
        json.dump(result, out, sort_keys=True)
        out.write("\n")
