"""Native workflow custody -> Rust inspect/export -> shipped JS HTTP download.

Fixed trusted-host fixture bytes only. No artifact store, runner, HTTP peer or
canonical node is substituted; downloaded observations never grant check authority.
"""
from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
from urllib.parse import urlsplit

from scoped_events_smoke import HttpServer, PRINCIPAL, REPOSITORY, TENANT, require

ROOT = Path(__file__).resolve().parents[2]
PAYLOAD = b"artifact\0bytes\xff"
BINARY_LOG = b"log\0bytes\xff"


def artifact_case(c, home, repository, config, credentials, incarnation, token, grants, before):
    fmt, artifact_root = config["object_format"], Path(config["artifacts"]["root"])
    copies = home / "artifact-receipts"
    copies.mkdir(mode=0o700)
    originals = sorted(Path(config["run_parent"]).rglob("job-*-artifacts.json"))
    logs = sorted(Path(config["run_parent"]).rglob("job-*-logs.json"))
    require(len(originals) == 1 and len(logs) == 2, "actual native output/log receipts are incomplete")
    saved = {}
    for path in [*originals, *logs]:
        saved[path] = path.read_bytes()
        (copies / path.name).write_bytes(saved[path])
    output = json.loads(saved[originals[0]])
    require(output["manifest"]["job_id_hex"] == b"a_success".hex()
            and len(output["manifest"]["outputs"]) == 1
            and output["manifest"]["outputs"][0]["executable"] is True,
            "native artifact is not the selected executable producer output")
    require((home / "artifact-delivery-verified").read_bytes() == b"verified",
            "dependent failed job did not verify same-attempt bytes and executable mode")
    selections = [(copies / originals[0].name, output, {"path_hex": b"result.bin".hex()}, PAYLOAD)]
    seen_jobs = set()
    for path in logs:
        value = json.loads(saved[path])
        job = bytes.fromhex(value["manifest"]["job_id_hex"]).decode()
        require(job in ["a_success", "b_failure"] and job not in seen_jobs
                and [row["stream"] for row in value["manifest"]["logs"]] == ["stdout", "stderr"],
                "skipped job gained logs or an executed stream disappeared")
        seen_jobs.add(job)
        require(value["manifest"]["observed_job_outcome"] == ("succeeded" if job == "a_success" else "failed"),
                "retained native log promoted failed execution")
        for row in value["manifest"]["logs"]:
            require(row["step_index"] == 0 and row["output_complete"] is True
                    and row["exit_code"] == (0 if job == "a_success" else 7), "native step observation changed")
            expected = (b"workflow-ok" if job == "a_success" else b"workflow-failed") if row["stream"] == "stdout" \
                else BINARY_LOG if job == "a_success" else b""
            selections.append((copies / path.name, value,
                               {"step_index": 0, "stream": row["stream"]}, expected))
    require(len(selections) == 5 and seen_jobs == {"a_success", "b_failure"},
            "one output and four exact executed streams required")
    scope = [artifact_root, TENANT, REPOSITORY, incarnation, "--trusted-local",
             "--trust-domain", "trusted-workflow-local-owner"]

    def selected_row(receipt, selector):
        rows = receipt["manifest"]["logs" if "stream" in selector else "outputs"]
        matches = [row for row in rows if all(row.get(k) == v for k, v in selector.items())]
        require(len(matches) == 1, "artifact selector lost its exact native receipt")
        return matches[0]

    for index, (_, receipt, selector, expected) in enumerate(selections):
        row = selected_row(receipt, selector)
        manifest = receipt["manifest"]
        metadata = json.loads(c.run("artifact", "inspect", *scope, "--id", row["artifact_id_sha256"]))
        require(metadata["type"] == "artifact_custody_result" and metadata["operation"] == "inspect"
                and metadata["payload_verified"] is True and metadata["refs_changed"] is False
                and metadata["artifact_id"] == row["artifact_id_sha256"]
                and metadata["payload_sha256"] == row["payload_sha256"] == hashlib.sha256(expected).hexdigest()
                and metadata["payload_bytes"] == row["payload_bytes"] == len(expected)
                and metadata["build_capsule_sha256"] == manifest["build_input_capsule_id"]
                and metadata["check_receipt_sha256"] == manifest["check_receipt_id"]
                and manifest["producer"]["source_rcr"].endswith("/alg:2/" + metadata["source_rcr_sha256"])
                and metadata["repository_incarnation_id"] == incarnation
                and metadata["canonical_repository_published"] is metadata["provenance_authenticated"] is False,
                "native store/receipt differ from independent output or stream bytes")
        exported = home / f"native-artifact-{index}"
        result = json.loads(c.run("artifact", "export", *scope, "--id", row["artifact_id_sha256"], "--output", exported))
        require(result["payload_verified"] is True and exported.read_bytes() == expected,
                "native export lost actual binary/empty stream bytes")
    c.facts[fmt + "_artifact_native_capture_and_delivery"] = True
    cli = ROOT / "scripts/fg_workflow_watch.mjs"
    descriptor = home / "artifact-input.json"
    watch = str(home / "watch.json")
    record, = c.node_command(cli, ["status", "--config", watch, "--trusted-local"])["records"]
    bound = ["--watch-config", watch, "--watch-id", record["id"]]
    first = c.node_command(cli, ["artifact-list", *bound, "--limit", "2"])
    rest = c.node_command(cli, ["artifact-list", *bound, "--after", first["next_after"]])
    items = first["items"] + rest["items"]
    require(len(first["items"]) == 2 and rest["next_after"] is None and len(items) == len(selections)
            and first["report_sha256"] == rest["report_sha256"] and first["commit"] == record["commit"]
            and len({item["selector"] for item in items}) == len(items)
            and first["payload_sha256_verified"] is False and str(home) not in json.dumps(items),
            "watched artifact listing lost its report, repeated rows or disclosed private paths")
    selected = []
    for _, receipt, selector, _ in selections:
        row = selected_row(receipt, selector)
        item, = [item for item in items if item["job_id_hex"] == receipt["manifest"]["job_id_hex"]
                 and all(item.get(k) == v for k, v in selector.items())]
        require(item["manifest_id_sha256"] == receipt["manifest_id_sha256"]
                and item["artifact_id"] == row["artifact_id_sha256"]
                and item["payload_sha256"] == row["payload_sha256"] and item["payload_bytes"] == row["payload_bytes"],
                "watcher listing differs from the native job receipt")
        selected.append(item["selector"])

    def watched_download(server, index, destination, expected=0):
        return c.node_command(cli, ["artifact-download", *bound, "--select", selected[index],
            "--endpoint", server.url, "--token-file", str(token), "--output", str(destination)],
            expected, error_reply=expected != 0)

    def download(server, index, destination, expected=0, receipt_override=None, *, block_stdout=False):
        path, receipt, selector, _ = selections[index]
        descriptor.write_text(json.dumps({"endpoint": server.url, "scope": {"tenant_id": TENANT,
            "repository_id": REPOSITORY, "repository_incarnation_id": incarnation,
            "trust_domain": "trusted-workflow-local-owner"}, "job_id_hex": receipt["manifest"]["job_id_hex"], **selector}))
        return c.node_command(cli, ["artifact-download", "--input", str(descriptor),
            "--receipt", str(receipt_override or path), "--token-file", str(token), "--output", str(destination)],
            expected, error_reply=expected != 0, block_stdout=block_stdout)

    def refused(server, name):
        row = selected_row(output, selections[0][2])
        url = urlsplit(server.url)
        connection = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
        try:
            connection.request("GET", url.path + "/api/v1/artifacts/" + row["artifact_id_sha256"],
                headers={"Authorization": "Bearer " + token.read_text(), "Connection": "close",
                    "User-Agent": "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)"})
            response = connection.getresponse()
            body = response.read(16385)
            c.record(kind="native_artifact_grant_probe", status=response.status, response_sha256=hashlib.sha256(body).hexdigest())
            require(response.status == 403 and len(body) <= 16384, "native artifact refusal was not HTTP403")
        finally:
            connection.close()
        destination = home / name
        result = download(server, 0, destination, 2)
        require(result["code"] == "artifact_http_refused" and not destination.exists(), "denied JS download published output")
        result = watched_download(server, 0, destination, 2)
        require(result["code"] == "artifact_http_refused" and not destination.exists(), "watcher bypassed artifact-read")

    grants("artifact-read")
    with HttpServer(c, repository, credentials, "operator-artifacts-disabled-" + fmt) as server:
        refused(server, "disabled-artifact")
    server = HttpServer(c, repository, credentials, "operator-artifacts-enabled-" + fmt)
    server.command.extend(["--artifact-root", str(artifact_root), "--expected-incarnation", incarnation])
    with server:
        grants("read")
        refused(server, "denied-artifact")
        grants("artifact-read")
        for index, (_, receipt, selector, expected) in enumerate(selections):
            destination = home / f"downloaded-artifact-{index}"
            result = download(server, index, destination)
            watched_bytes = home / f"watched-artifact-{index}"
            watched = watched_download(server, index, watched_bytes)
            require(watched_bytes.read_bytes() == expected and watched_bytes.stat().st_mode & 0o777 == 0o600
                    and watched["selector"] == selected[index] and watched["watch_id"] == record["id"]
                    and watched["manifest_id_sha256"] == receipt["manifest_id_sha256"]
                    and watched["artifact_id"] == result["artifact_id"] and watched["payload_sha256_verified"] is True
                    and watched["final_job_outcome"] == ("succeeded" if receipt["manifest"]["job_id_hex"] == b"a_success".hex() else "failed")
                    and watched.get("log_observation") == result.get("log_observation")
                    and watched["job_success_asserted"] is watched["canonical_repository_published"] is False,
                    "watched selection changed payload, scope, or the recorded step observation")
            require(destination.read_bytes() == expected == (home / f"native-artifact-{index}").read_bytes()
                    and destination.stat().st_mode & 0o777 == 0o600
                    and result["payload_sha256_verified"] is result["scope_matches_expected"] is True
                    and result["execution_performed"] is result["canonical_repository_published"] is False
                    and result["provenance_authenticated"] is result["job_success_asserted"] is False
                    and result["executable_mode_applied"] is False,
                    "JS download lost exact native bytes/mode or promoted evidence")
            if "stream" in selector:
                require(result["log_observation"]["output_complete"] is True
                        and result["log_observation"]["observed_job_outcome"] == receipt["manifest"]["observed_job_outcome"]
                        and result["log_observation"]["observed_step_outcome"] ==
                        ("succeeded" if receipt["manifest"]["job_id_hex"] == b"a_success".hex() else "failed")
                        and result["log_observation"]["exit_code"] ==
                        (0 if receipt["manifest"]["job_id_hex"] == b"a_success".hex() else 7),
                        "download changed failed or empty stream observation")
            collision = download(server, index, destination, 2)
            require(collision["code"] == "artifact_output_exists" and destination.read_bytes() == expected,
                    "duplicate download changed original output")
        c.facts[fmt + "_artifact_binary_empty_failed_logs"] = True
        wrong = json.loads(json.dumps(output))
        wrong["manifest"]["outputs"][0]["payload_sha256"] = "0" * 64
        wrong_path = copies / "wrong-receipt.json"
        wrong_path.write_text(json.dumps(wrong))
        rejected = home / "wrong-artifact"
        result = download(server, 0, rejected, 2, wrong_path)
        require(result["code"] == "artifact_metadata_mismatch" and not rejected.exists(), "wrong selected bytes acquired output")
        # Keep the exact native payload and locator. Change only the expected
        # producer binding, once per field for a file and a failed step's log.
        for index, (_, original, selector, _) in enumerate(selections):
            manifest = original["manifest"]
            if "stream" in selector and (manifest["observed_job_outcome"] != "failed" or selector["stream"] != "stdout"):
                continue
            for field in ("build_input_capsule_id", "check_receipt_id", "source_rcr"):
                wrong = json.loads(json.dumps(original))
                target = wrong["manifest"]["producer"] if field == "source_rcr" else wrong["manifest"]
                value = target[field]
                target[field] = value[:-1] + ("0" if value[-1] != "0" else "1")
                path = copies / f"wrong-{index}-{field}.json"
                path.write_text(json.dumps(wrong))
                destination = home / f"rejected-{index}-{field}"
                result = download(server, index, destination, 2, path)
                require(result["code"] == "artifact_metadata_mismatch" and not destination.exists(),
                        f"changed {field} admitted a download")
        # Revoke after actual successful reads, then re-enable for restart.
        grants("read")
        refused(server, "revoked-artifact")
        grants("artifact-read")
        c.facts[fmt + "_artifact_download_grant_and_ceiling_twins"] = True
    for index, (_, receipt, selector, expected) in enumerate(selections):
        path = home / f"watched-artifact-{index}"
        checked = c.node_command(cli, ["artifact-verify", *bound, "--select", selected[index], "--output", str(path)])
        require(checked["read_only"] is checked["payload_sha256_verified"] is True
                and checked["artifact_id"] == selected_row(receipt, selector)["artifact_id_sha256"]
                and checked["selector"] == selected[index] and path.read_bytes() == expected,
                "offline watcher verification lost the original selection or bytes")
    c.facts[fmt + "_watched_artifact_round_trip"] = True
    # Output loss follows actual create-only file publication. Cover an output
    # file, binary stderr and empty failed stderr beside their normal downloads.
    retained_outputs = 0
    for index, (receipt_path, receipt, selector, expected) in enumerate(selections):
        if "stream" in selector and selector["stream"] != "stderr":
            continue
        lost = home / f"unreported-artifact-{index}"
        reporting = HttpServer(c, repository, credentials, f"operator-artifacts-output-{fmt}-{index}")
        reporting.command.extend(["--artifact-root", str(artifact_root), "--expected-incarnation", incarnation])
        with reporting:
            result = download(reporting, index, lost, 3, block_stdout=True)
        require(result["type"] == "workflow_artifact_download_error"
                and result["code"] == "artifact_download_local_or_output_failure"
                and result["output_may_exist"] is True
                and result["execution_performed"] is result["canonical_repository_published"] is False,
                "artifact report loss concealed possible local publication or changed its typed failure")
        require(lost.read_bytes() == expected == (home / f"native-artifact-{index}").read_bytes()
                and hashlib.sha256(lost.read_bytes()).hexdigest() == selected_row(receipt, selector)["payload_sha256"]
                and lost.stat().st_mode & 0o777 == 0o600 and lost.stat().st_nlink == 1
                and not any(home.glob("*.writing-*")),
                "lost report did not retain exact private native bytes with completed staging cleanup")
        # The native listener has stopped. Retry must refuse the existing local
        # result before any metadata/content fetch, without replacing its bytes.
        collision = download(reporting, index, lost, 2)
        require(collision["code"] == "artifact_output_exists" and lost.read_bytes() == expected
                and all(path.read_bytes() == data for path, data in saved.items())
                and (home / "executions").read_bytes() == b"sf"
                and c.run("at", repository, TENANT, REPOSITORY, "latest") == before,
                "offline retry changed original output, receipts, execution or canonical state")
        verify_args = ["artifact-verify", "--input", str(descriptor), "--receipt", str(receipt_path), "--output"]
        before_verification = lost.stat()
        verified = c.node_command(cli, [*verify_args, str(lost)])
        after_verification = lost.stat()
        row = selected_row(receipt, selector)
        require(verified["type"] == "workflow_artifact_verification" and verified["read_only"]
                and verified["artifact_id"] == row["artifact_id_sha256"]
                and verified["manifest_id_sha256"] == receipt["manifest_id_sha256"]
                and verified["payload_sha256"] == row["payload_sha256"] and verified["payload_bytes"] == len(expected)
                and verified["payload_sha256_verified"] and verified["receipt_scope_matches_expected"]
                and verified["provenance_authenticated"] is False and verified["job_success_asserted"] is False
                and lost.read_bytes() == expected
                and all(getattr(before_verification, key) == getattr(after_verification, key)
                        for key in ("st_dev", "st_ino", "st_mode", "st_mtime_ns", "st_ctime_ns")),
                "offline verification failed to recover the exact saved artifact bytes and observation")
        if "stream" in selector:
            require(verified["log_observation"]["output_complete"] == row["output_complete"]
                    and verified["log_observation"]["observed_step_outcome"] == row["observed_step_outcome"],
                    "offline log verification changed its original execution observation")
        else:
            tampered = home / "changed-saved-artifact"
            changed = bytes([expected[0] ^ 1]) + expected[1:]
            tampered.write_bytes(changed)
            rejected = c.node_command(cli, [*verify_args, str(tampered)], 2, error_reply=True)
            require(rejected["code"] == "artifact_payload_mismatch" and tampered.read_bytes() == changed,
                    "offline verifier accepted or modified a same-length artifact substitution")
        retained_outputs += 1
    require(retained_outputs == 3, "report-loss coverage must include output, binary log and empty failed log")
    c.facts[fmt + "_artifact_output_loss_retains_bytes"] = True
    # Restart without original jobs/receipts at their old paths. The client has
    # only exact copied receipts; the server retains its immutable artifact store.
    runs, retained = Path(config["run_parent"]), home / "retained-artifact-runs"
    runs.rename(retained)
    try:
        unavailable = c.node_command(cli, ["artifact-verify", *bound, "--select", selected[0],
            "--output", str(home / "watched-artifact-0")], 2, error_reply=True)
        require(unavailable["code"] == "artifact_watch_custody_invalid" and unavailable["read_only"] is True
                and not runs.exists(), "missing dispatch acquired a fallback receipt or recreated custody")
        restarted = HttpServer(c, repository, credentials, "operator-artifacts-restart-" + fmt)
        restarted.command.extend(["--artifact-root", str(artifact_root), "--expected-incarnation", incarnation])
        with restarted:
            destination = home / "restarted-artifact"
            result = download(restarted, 0, destination)
            require(destination.read_bytes() == PAYLOAD and result["artifact_id"] ==
                    output["manifest"]["outputs"][0]["artifact_id_sha256"], "restart replaced the original artifact identity")
    finally:
        retained.rename(runs)
    require(all(path.read_bytes() == data for path, data in saved.items())
            and (home / "executions").read_bytes() == b"sf"
            and c.run("at", repository, TENANT, REPOSITORY, "latest") == before
            and not any(home.glob("*.writing-*")), "artifact reads reran jobs, changed custody/state or leaked staging")
    c.facts[fmt + "_artifact_restart_custody_and_no_reexecution"] = True
