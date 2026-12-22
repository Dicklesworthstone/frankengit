"""Exercise attribute-aware PR and queue preparation on an actual loopback node."""
import argparse
from contextlib import contextmanager
from email import policy
from email.parser import BytesParser
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from merge_preparation_smoke import (
    ATTRIBUTE_CASES, BUILTIN, IDENTITY, PRINCIPAL, REPOSITORY, SOURCE, TARGET, TENANT,
    current_state, executable, expected_attribute_result, fixture, inspect_bundle, require,
)

REVIEWER = "a4" * 16
LANDER = "a5" * 16
MESSAGE = "prepared merge\n"
PULL = "/api/v1/pulls/1"
QUEUE = "/api/v1/queues/1"
KINDS = {"Binary": "binary", "Mode": "mode", "ModifyDelete": "modify_delete",
         "Content": "content", "AttributesRequireDriver": "attributes_require_driver"}


def multipart(command, bundle):
    boundary = secrets.token_hex(24)
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="command"\r\n'
            'Content-Type: application/x-www-form-urlencoded\r\n\r\n').encode() + command
    if bundle is not None:
        body += (f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="bundle"; '
                 'filename="candidate.bundle"\r\nContent-Type: application/x-git-bundle\r\n\r\n').encode() + bundle
    return f"multipart/form-data; boundary={boundary}", body + f"\r\n--{boundary}--\r\n".encode()


def artifact(media, body):
    if media.partition(";")[0].strip().lower() == "application/json":
        return json.loads(body), None
    envelope = BytesParser(policy=policy.strict).parsebytes(
        f"Content-Type: {media}\r\n\r\n".encode() + body)
    require(envelope.get_content_type() == "multipart/mixed", "unexpected preparation response")
    metadata, payload = envelope.iter_parts()
    for part, name, mime in [(metadata, "metadata", "application/json"),
                             (payload, "bundle", "application/x-git-bundle")]:
        require(part.get_content_type() == mime and
                part.get_param("name", header="content-disposition") == name, "wrong candidate part")
    receipt = json.loads(metadata.get_payload(decode=True))
    bundle = payload.get_payload(decode=True)
    require(receipt["bundle"]["bytes"] == len(bundle) and
            receipt["bundle"]["sha256"] == sha256(bundle).hexdigest(), "corrupt candidate bundle")
    return receipt, bundle


def diagnostic(data, tokens=()):
    message = data.decode(errors="replace")
    for value in (*tokens, TENANT, REPOSITORY, PRINCIPAL, REVIEWER, LANDER):
        message = message.replace(value, "[fixture]")
    sys.stderr.write(message)


@contextmanager
def serve(binary, root, scope, incarnation, step):
    grants = root / "credentials"
    stop = root / "stop"
    tokens = {}
    with os.fdopen(os.open(grants, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as output:
        print("frankengit-http-credentials-v2", TENANT, REPOSITORY, incarnation, file=output)
        for actor, permissions, refs in [
            (PRINCIPAL, "read,pulls-read,queues-read", "none"),
            (REVIEWER, "reviews-write", "none"),
            (LANDER, "queues-land", "exact:" + TARGET.encode().hex()),
        ]:
            tokens[actor] = secrets.token_hex(32)
            print(sha256(tokens[actor].encode()).hexdigest(), actor, permissions, refs, file=output)
    args = [binary, "serve-http", *scope, "127.0.0.1:0", "--trusted-local",
            "--credentials-file", grants, "--expected-incarnation", incarnation,
            "--allow-pulls", "--allow-queues", "--allow-queue-landings", "--continuous", "--stop-file", stop]
    stdout, stderr = root / "server.out", root / "server.err"
    with stdout.open("xb") as out, stderr.open("xb") as err:
        started = time.monotonic_ns()
        child = subprocess.Popen(args, stdout=out, stderr=err)
        try:
            deadline = time.monotonic() + 45
            with stdout.open("rb") as stream:
                line = b""
                while time.monotonic() < deadline:
                    require(child.poll() is None, "serve-http stopped before readiness")
                    line += stream.readline()
                    if line.endswith(b"\n"):
                        ready = json.loads(line)
                        if ready.get("type") == "smart_http_listening":
                            break
                        line = b""
                    time.sleep(0.025)
                else:
                    raise TimeoutError("serve-http readiness")
            endpoint = urlsplit(ready["url"])
            require(endpoint.scheme == "http" and endpoint.hostname == "127.0.0.1" and
                    endpoint.path == f"/{REPOSITORY}.git" and ready["repository_incarnation"] == incarnation,
                    "wrong fixture listener")
            step("serve", started, "smart_http_listening", ready["type"], 0)
            yield endpoint, tokens
        finally:
            started = time.monotonic_ns()
            try:
                stop.touch(exist_ok=False)
                code = child.wait(timeout=60)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=10)
                diagnostic(stderr.read_bytes(), tokens.values())
            step("drain", started, 0, code, code)


def browser_resolution(chrome, root, endpoint, token, kind, commit, step):
    """Have the served PR page independently construct and inspect the same commit."""
    probe = Path(__file__).with_name("browser_pages_probe.mjs")
    config = dict(chrome=chrome, profileDir=str(root / "chrome"), base=endpoint.geturl() + "/",
                  only=["merge-resolution"], tokens={"read": token},
                  seed=dict(identity=IDENTITY, message=MESSAGE, profile=BUILTIN, kind=kind, commit=commit))
    start = time.monotonic_ns()
    result = subprocess.run([os.environ.get("FGE_NODE") or "node", "--experimental-websocket", probe, "-"],
                            input=json.dumps(config).encode(), capture_output=True, timeout=180)
    diagnostic(result.stderr, [token])
    report = json.loads(result.stdout)
    if result.returncode or report.get("type") != "browser_pages_probe":
        diagnostic(result.stdout, [token])
        raise AssertionError("browser probe failed")
    page, = report["pages"]
    if page["error"]:
        diagnostic(page["error"].encode(), [token])
        raise AssertionError("PR page failed to resolve the conflict")
    require(not page["violations"] and page["booted"], "browser failed to boot or violated CSP")
    # Chrome emits a network diagnostic for the expected 409 conflict.
    require(all(e["kind"] == "log-network" and "409" in e["text"] for e in page["errors"]),
            "unexpected browser error")
    operations = [(r["path"].removeprefix(endpoint.path + PULL), r["status"]) for r in page["api"]
                  if r["path"].startswith(endpoint.path + PULL + "/")]
    require(operations == [("/prepare", 409), ("/resolve", 200), ("/inspect", 200)],
            "unexpected browser requests during resolution")
    require(page["steps"]["resolve"] == {"profile": BUILTIN, "inspected": True}, "uninspected resolution")
    step("browser-resolve-inspect", start, BUILTIN, page["steps"]["resolve"]["profile"], result.returncode)


def exercise(engine, root, fmt, case, log, revision, chrome=None):
    binary, digest = engine
    rule, edit, conflict = case
    history = fixture(root / "source", fmt, case=(rule, edit))
    scope = [root / "node", TENANT, REPOSITORY]

    def step(name, start, expected, actual, code):
        print(json.dumps(dict(sha=revision, fg_sha256=digest, object_format=fmt, step=name,
                              input=dict(attributes=rule, edit=edit), expected=expected, actual=actual,
                              exit_code=code, elapsed_ms=(time.monotonic_ns() - start) // 1_000_000)),
              file=log, flush=True)
        require(actual == expected and code == 0, f"{name} expected {expected}, got {actual} (exit {code})")

    def cli(name, *args):
        start = time.monotonic_ns()
        result = subprocess.run([binary, *args], capture_output=True, timeout=120)
        diagnostic(result.stderr)
        step(name, start, 0, result.returncode, result.returncode)
        return result.stdout

    cli("init", "init", *scope, fmt)
    cli("import", "import", *scope, PRINCIPAL, "attrs-import", root / "source")
    common = [*scope, "1", "--trusted-local", "--object-format", fmt]
    refs = ["--target-ref", TARGET, "--source-ref", SOURCE]
    cli("open", "pr", "open", *common, "--principal", PRINCIPAL, "--expected-version", "0",
        "--idempotency-key", "open", *refs, "--expected-source", history["source"],
        "--expected-target", history["target"], "--title", "Queue fixture", "--body", "Native candidate")
    incarnation = json.loads(cli("checks", "pr", "checks", *common))["repository_incarnation"]
    cli("enqueue", "queue", "enqueue", *common, "--principal", PRINCIPAL, "--expected-incarnation",
        incarnation, "--pull-request", "1", "--expected-pull-version", "1", *refs,
        "--expected-source-tip", history["source"], "--expected-target-tip", history["target"],
        "--idempotency-key", "enqueue", "--expected-version", "0", "--priority", "10")
    cli("protect", "protection", "set", *scope, "--trusted-local", "--object-format", fmt,
        "--principal", PRINCIPAL, "--admin", PRINCIPAL, "--idempotency-key", "protect",
        "--expected-version", "0", "--expected-epoch", "1", "--require-merge-queue", TARGET,
        "--require-reviewer", TARGET + ":" + REVIEWER, "--require-approvals", TARGET + ":1",
        "--approval-survival", TARGET + ":exact-candidate")
    before = current_state(binary, scope[0])
    subject = dict(object_format=fmt, pull_request_version=1, policy_epoch=2,
                   source_ref=SOURCE, target_ref=TARGET, source_tip=history["source"], target_tip=history["target"])
    queue = dict(expected_incarnation=incarnation, object_format=fmt, expected_version=1, pull_request=1,
                 expected_pull_request_version=1, expected_policy_epoch=2,
                 source_ref_hex=SOURCE.encode().hex(), target_ref_hex=TARGET.encode().hex(),
                 expected_source_tip=history["source"], expected_target_tip=history["target"])
    author = dict(author=IDENTITY, committer=IDENTITY, timestamp=1)
    pull_form = dict(**subject, **author, message=MESSAGE)
    queue_form = dict(**queue, **author, message_hex=MESSAGE.encode().hex())

    with serve(binary, root, scope, incarnation, step) as (endpoint, tokens):
        def post(name, path, fields, expected, *, actor=PRINCIPAL, key=None, bundle=None):
            start = time.monotonic_ns()
            headers = {"Connection": "close", "Authorization": "Bearer " + tokens[actor],
                       "User-Agent": "frankengit-e2e (+https://github.com/Dicklesworthstone/frankengit)"}
            data = urlencode(fields).encode()
            if key:
                headers["Idempotency-Key"] = key
                headers["Content-Type"], data = multipart(data, bundle)
            else:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            connection = HTTPConnection(endpoint.hostname, endpoint.port, timeout=30)
            try:
                connection.request("POST", endpoint.path + path, body=data, headers=headers)
                response = connection.getresponse()
                body = response.read(1024 * 1024 + 1)
                require(len(body) <= 1024 * 1024, "oversized fixture response")
                status = response.status
            finally:
                connection.close()
            step(name, start, expected, status, int(status != expected))
            return artifact(response.getheader("Content-Type"), body)

        preparations = []
        for route, resource, form in [("pull", PULL, pull_form), ("queue", QUEUE, queue_form)]:
            path = resource + "/prepare"
            status = 409 if conflict else 200
            default = post(route + "-default", path, form, status)
            explicit = post(route + "-explicit", path, dict(**form, profile=BUILTIN), status)
            require(default == explicit, "implicit and explicit candidates differ")
            metadata, bundle = default
            require(metadata["profile"] == BUILTIN and metadata["read_only"] is True and
                    all(metadata[k] is False for k in ("objects_staged", "transaction_created",
                                                       "published", "merge_authorized")), "wrong profile or effects")
            if conflict:
                row, = metadata["conflicts"]
                require(row["kind"] == KINDS[conflict] and row["path_hex"] == b"f.txt".hex()
                        and metadata["merge_base"] == history["base"] and metadata["candidate"] is None
                        and metadata["bundle"] is None and bundle is None, "wrong conflict")
            legacy, previous = post(route + "-legacy", path, dict(**form, profile="path-merge-v1"),
                                    409 if rule else 200)
            require(legacy["profile"] == "path-merge-v1", "wrong explicit legacy profile")
            if rule:
                # Shape and mode conflicts are decided before either driver sees the bytes.
                expected = KINDS[conflict] if conflict in ("ModifyDelete", "Mode") else "attributes_require_driver"
                legacy_row, = legacy["conflicts"]
                require(previous is None and legacy_row["kind"] == expected and
                        legacy_row["path_hex"] == b"f.txt".hex(), "wrong legacy conflict")
            else:
                require(legacy["candidate"] == metadata["candidate"] and previous == bundle,
                        "plain repository candidate changed")
            preparations.append(default)

        direct, queued = preparations
        require(direct[1] == queued[1], "different bundle from queue and PR")
        if conflict == "AttributesRequireDriver":
            # An unsupported driver or changed rule has no automatic landing.
            require(queued[0]["landing"] is None, "landing for unsupported attributes")
        else:
            if conflict:
                resolved = dict(**pull_form, merge_base=history["base"], resolution=b"f.txt".hex() + ":ours")
                metadata, bundle = post("resolve", PULL + "/resolve", resolved, 200)
                require(metadata["profile"] == BUILTIN and metadata["state"] == "resolved" and
                        metadata["resolutions"][0]["choice"] == "ours", "wrong resolution")
            else:
                metadata, bundle = queued
                require(metadata["candidate"] == direct[0]["candidate"], "PR and queue disagree")
            tree, commit = expected_attribute_result(fmt, history, rule, edit, bool(conflict))
            candidate = metadata["candidate"]
            require((candidate["tree"], candidate["commit"], candidate["merge_base"]) ==
                    (tree, commit, history["base"]), "incorrect candidate")
            require(inspect_bundle(bundle, fmt, history["target"], history["source"])[0] == commit,
                    "wrong advertised commit")
            if conflict and chrome:
                browser_resolution(chrome, root, endpoint, tokens[PRINCIPAL], KINDS[conflict], commit, step)
            path = QUEUE + "/land-candidate"
            command = dict(**queue, merge_base=history["base"], expected_commit=commit)
            if not conflict:
                landing = metadata["landing"]
                require(landing["api_path"] == path and
                        parse_qs(landing["command_form"], strict_parsing=True, keep_blank_values=True) ==
                        parse_qs(urlencode(command)), "queue landing template drift")
            denied, _ = post("unreviewed", path, command, 409, actor=LANDER, key="unreviewed", bundle=bundle)
            require(denied["outcome"] == "refused" and denied["refusal_code"] == "EvidenceMissing"
                    and denied["refs_changed"] is False, "wrong decision without approval")
            approval = dict(**subject, expected_version=0, merge_base=history["base"],
                            candidate_commit=commit, reason="Reviewed exact candidate")
            review, _ = post("approve", PULL + "/reviews/approve", approval, 200,
                             actor=REVIEWER, key="approve", bundle=bundle)
            require(review["outcome"] == "committed", "missing approval")
            # The first attempt already has a terminal decision. Approval only affects a fresh attempt.
            refused_retry, _ = post("retry-refusal-after-review", path, command, 409, actor=LANDER, key="unreviewed")
            require(refused_retry == denied, "approval rewrote a refusal")
            landed = post("land", path, command, 200, actor=LANDER, key="land", bundle=bundle)
            require(landed[0]["outcome"] == "committed" and landed[0]["refs_changed"] is True,
                    "missing queue landing")
            retry = post("retry-without-bundle", path, command, 200, actor=LANDER, key="land")
            require(retry == landed, "terminal recovery changed the outcome")
    start = time.monotonic_ns()
    after = current_state(binary, scope[0])
    if conflict == "AttributesRequireDriver":
        require(after == before, "refused construction changed repository state")
    else:
        target = f"  {TARGET} -> {history['target']}\n".encode()
        require(before[0].count(target) == 1 and
                after[0] == before[0].replace(target, f"  {TARGET} -> {commit}\n".encode()),
                "expected only the target ref to advance")
    step("authority-generation-delta", start, 0 if conflict == "AttributesRequireDriver" else 3,
         after[2] - before[2], 0)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--fg", type=Path, required=True)
    args.add_argument("--log", type=Path, required=True)
    args.add_argument("--revision", required=True)
    args.add_argument("--chrome", help="Also resolve every supported conflict in the served PR page")
    options = args.parse_args()
    engine = executable(options.fg)
    with options.log.open("x") as log:
        for fmt in ("sha1", "sha256"):
            for case in ATTRIBUTE_CASES:
                start = time.monotonic_ns()
                try:
                    with tempfile.TemporaryDirectory(prefix="fg-attributes-http-") as tmp:
                        exercise(engine, Path(tmp), fmt, case, log, options.revision, options.chrome)
                except Exception as error:
                    # A semantic failure can follow an expected HTTP status. Log no raw response.
                    print(json.dumps(dict(sha=options.revision, fg_sha256=engine[1], object_format=fmt,
                                          step="case", input=dict(attributes=case[0], edit=case[1]),
                                          expected="complete", actual=type(error).__name__, exit_code=1,
                                          elapsed_ms=(time.monotonic_ns() - start) // 1_000_000)), file=log)
                    raise
    require(executable(options.fg) == engine, "binary changed during campaign")


if __name__ == "__main__":
    main()
