"""Exercise a prebuilt fg with real HTTP, durable authority and cold processes.

Covers both observation-only legacy dispatch/replay (.4.57) and canonical RCR
settlement, active outbox retirement, receipt recovery, strict SSRF/legacy
refusals, guarded canonical dead-letter replay, and ambiguous-reply escalation
(.4.55). No Cargo, substitute forge, HTTPS/TLS, or receiver-side exactly-once
claim. Python independently checks the HMAC and payload against fg's canonical
inspection.
"""
import argparse
import contextlib
import hashlib
import hmac
import http.server
import json
import pathlib
import socket
import subprocess
import sys
import threading
import time
import traceback

TENANT, REPOSITORY, PRINCIPAL = "1" * 32, "2" * 32, "3" * 32
SECRET = b"0123456789abcdef0123456789abcdef"
ROTATED = b"fedcba9876543210fedcba9876543210"


class Receiver:
    def __init__(self, transcript=None):
        self.records, self.status = [], 200
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def setup(self):
                self.request.settimeout(3)
                super().setup()

            def do_POST(self):
                size = int(self.headers.get("Content-Length", "-1"))
                if not 0 <= size <= 64 * 1024 * 1024:
                    self.send_error(413)
                    return
                body = self.rfile.read(size)
                if len(body) != size:
                    self.send_error(400)
                    return
                record = {"headers": dict(self.headers.items()),
                          "body": body, "status": owner.status}
                owner.records.append(record)
                if transcript is not None:
                    # Compare the original bytes in check(). The durable trace
                    # needs only equality, order and the receiver outcome.
                    attempt = self.headers.get("X-FrankenGit-Attempt", "")
                    observation = {
                        "sequence": len(owner.records),
                        "attempt": int(attempt) if attempt.isascii() and attempt.isdecimal()
                                   and len(attempt) <= 10 else None,
                        "status": record["status"],
                        "body_bytes": len(body),
                        "body_sha256": hashlib.sha256(body).hexdigest(),
                    }
                    with transcript.open("a", encoding="utf-8") as output:
                        output.write(json.dumps(observation) + "\n")
                if owner.status is None:
                    self.close_connection = True
                    return
                self.send_response(owner.status)
                self.send_header("Content-Length", "2")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"ok")

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/hook"
        self.worker = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.05})
        self.worker.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=5)
        if self.worker.is_alive():
            raise RuntimeError("receiver did not drain")

    def check(self, index, secret, inspected, attempt, delivery_id=None):
        record = self.records[index]
        headers = {key.lower(): value for key, value in record["headers"].items()}
        body = record["body"]
        expected_id = inspected["delivery_id"] if delivery_id is None else delivery_id
        expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
        assert hmac.compare_digest(headers["x-frankengit-signature-256"], expected)
        assert headers["x-frankengit-attempt"] == str(attempt)
        assert headers["x-frankengit-delivery"] == expected_id
        assert headers["user-agent"].startswith("FrankenGit-Webhook/")
        payload = json.loads(body)
        assert payload["schema"] == "frankengit.webhook.v1"
        assert payload["delivery_id"] == expected_id, "delivery_id"
        for field in ("destination", "payload_root", "events_count", "events"):
            assert payload[field] == inspected[field], field
        assert len(payload["events"]) == payload["events_count"] == 1
        assert bytes.fromhex(payload["events"][0]["canonical_frame_hex"])
        return body


class Campaign:
    def __init__(self, fg, root):
        if not __debug__:
            raise RuntimeError("the webhook campaign requires Python assertions enabled")
        self.fg, self.root = str(pathlib.Path(fg).resolve(strict=True)), root
        self.counter, self.facts, self.last_stderr = 0, {}, ""

    def run_status(self, label, args, expected_codes):
        self.counter += 1
        stem = f"{self.counter:03d}-{label}"
        argv = [self.fg, "--timeout-secs", "120", *map(str, args)]
        try:
            result = subprocess.run(argv, capture_output=True, timeout=180, check=False)
        except subprocess.TimeoutExpired:
            # TimeoutExpired would render the original argv, including secrets.
            raise RuntimeError(f"{stem} exceeded the 180 second deadline") from None
        (self.root / f"{stem}.err").write_bytes(result.stderr)
        self.last_stderr = result.stderr.decode("utf-8", errors="replace")
        redacted = [arg if i == 0 or argv[i - 1] not in ("--secret", "--new-secret", "--body", "--title")
                    else "[redacted]" for i, arg in enumerate(argv)]
        with (self.root / "commands.jsonl").open("a", encoding="utf-8") as journal:
            journal.write(json.dumps({"step": stem, "argv": redacted,
                                      "stdout_bytes": len(result.stdout),
                                      "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
                                      "exit_code": result.returncode}) + "\n")
        if result.stderr:
            sys.stderr.buffer.write(result.stderr)
            sys.stderr.buffer.flush()
        assert result.returncode in expected_codes, (stem, result.returncode, expected_codes)
        return result.returncode, result.stdout

    def run(self, label, args, expected=0):
        _, stdout = self.run_status(label, args, (expected,))
        return stdout

    def exercise_filtered_resume(self, fmt):
        """An unmatched subscription must not strand a partially delivered plan."""
        label = f"{fmt}-filtered-resume"
        storage = self.root / label
        scope = [storage, TENANT, REPOSITORY, "--trusted-local"]
        fmt_args = ["--object-format", fmt]
        self.run(label + "-init", ["init", storage, TENANT, REPOSITORY, fmt])

        def read(action, *selection):
            return json.loads(self.run(f"{label}-{action}", [
                "webhook", action, *scope, *selection, *fmt_args]))

        with contextlib.ExitStack() as owned:
            receivers = {i: owned.enter_context(contextlib.closing(Receiver())) for i in (7, 8, 9)}

            def subscribe(i, family):
                self.run(f"{label}-register-{i}", [
                    "webhook", "register", *scope, "--id", i, "--url", receivers[i].url,
                    "--filter", family, "--secret", SECRET.hex(), "--permissive-for-tests"])

            def counts():
                return [len(receiver.records) for receiver in receivers.values()]

            subscribe(7, "issue")
            subscribe(8, "discussion")
            subscribe(9, "all")
            self.run(label + "-publish", [
                "issue", "open", *scope[:3], "1", "--trusted-local", "--principal", PRINCIPAL,
                "--idempotency-key", label, "--expected-version", "0",
                "--title", "Filtered subscriptions", "--body", "Private fixture text", *fmt_args])
            entry, = read("outbox")["entries"]
            selection = ["--delivery-id", entry["delivery_id"], "--destination", entry["destination"]]
            inspected = read("inspect", *selection)

            def progress(snapshot):
                result = read("progress", *selection, "--expected-head", snapshot["snapshot_token"])
                assert result["source_head"] == snapshot["source_head"]
                assert result["snapshot_token"] == snapshot["snapshot_token"]
                assert result["delivery_id"] == entry["delivery_id"]
                assert result["destination"] == entry["destination"]
                assert result["node_closed"] and not result["sent"]
                assert [r["route_id"] for r in result["routes"]] == ["7", "9"]
                assert all(set(r) == {"route_id", "state", "attempt_ordinal", "attempt_limit",
                                      "not_before_millis"} for r in result["routes"])
                encoded = json.dumps(result)
                assert all(r.url not in encoded for r in receivers.values())
                assert all(value not in encoded for value in (
                    SECRET.hex(), "Private fixture text", "payload_root", "binding",
                    inspected["events"][0]["canonical_frame_hex"]))
                return result

            def refuse_read(step, args):
                assert not self.run(f"{label}-{step}", [
                    "webhook", "progress", *scope, *args, *fmt_args], 2)

            refuse_read("unclaimed", selection)
            assert "no authenticated canonical dispatch plan" in self.last_stderr

            def sweep(step, expected, ids=(9, 8, 7), principal=PRINCIPAL):
                cmd = ["webhook", "dispatch", "fanout", *scope, "--at-least-once",
                       "--canonical-principal", principal, "--max-total-deliveries", "1",
                       "--permissive-for-tests", *fmt_args]
                for i in ids:
                    cmd += ["--route", f"{i}:{entry['destination']}"]
                raw = self.run(f"{label}-{step}", cmd, expected)
                return [json.loads(line) for line in raw.splitlines()]

            row, summary = sweep("pause", 1)
            assert not row["active_retired"] and summary["pending_routes"] == 1
            assert summary["attempts"] == summary["accepted_routes"] == 1
            assert counts() == [1, 0, 0]
            original_body = receivers[7].check(0, SECRET, inspected, 1)
            partial = read("outbox")
            assert len(partial["entries"]) == 1
            paused = progress(partial)
            assert paused["progress_root"] == row["progress_root"] and not paused["finished"]
            assert [(r["state"], r["attempt_ordinal"]) for r in paused["routes"]] == [
                ("delivered", 1), ("pending", 1)]
            refuse_read("wrong-destination", [*selection[:-1], "other-destination"])
            refuse_read("send-flag", [*selection, "--at-least-once"])
            assert read("outbox") == partial and counts() == [1, 0, 0]

            def refuse(step, **options):
                assert not sweep(step, 2, **options)
                assert "canonical dispatch plan mismatch" in self.last_stderr
                assert counts() == [1, 0, 0] and read("outbox") == partial

            refuse("omitted", ids=(7, 8))
            refuse("owner", principal="4" * 32)
            subscribe(9, "discussion")
            refuse("narrowed")
            subscribe(7, "discussion")
            refuse("empty")
            assert progress(partial) == paused
            subscribe(7, "issue")
            subscribe(9, "all")
            subscribe(8, "issue")
            refuse("widened")
            subscribe(8, "discussion")

            row, summary = sweep("resume", 0)
            assert row["active_retired"] and row["canonical_settled"]
            assert summary["attempts"] == 1 and summary["accepted_routes"] == 2
            assert summary["filtered_routes"] == 1 and summary["pending_routes"] == 0
            assert counts() == [1, 0, 1]
            assert receivers[9].check(0, SECRET, inspected, 1) == original_body
            retired = read("outbox")
            assert not retired["entries"]
            receipt = read("receipt", *selection)
            assert receipt["retired"] and receipt["disposition"] == "acknowledged"
            refuse_read("stale-token", [*selection, "--expected-head", partial["snapshot_token"]])
            assert "SnapshotMoved" in self.last_stderr
            finished = progress(retired)
            assert finished["finished"] and finished["progress_root"] == row["progress_root"]
            assert [r["state"] for r in finished["routes"]] == ["delivered", "delivered"]
            assert finished["routes"][0] == paused["routes"][0]
            assert finished["routes"][1]["attempt_ordinal"] == 1
            final, = sweep("reopen", 0)
            assert final["attempts"] == 0 and read("outbox") == retired
            assert counts() == [1, 0, 1]
            with (self.root / "compaction.ndjson").open("a", encoding="utf-8") as evidence:
                for i, receiver in receivers.items():
                    evidence.write(json.dumps({
                        "schema": "frankengit.e2e.v1", "kind": "webhook_fanout",
                        "format": fmt, "scenario": label, "fixture_sequence": 1, "webhook": i,
                        "attempts_observed": len(receiver.records), "retired": receipt["retired"],
                        "state": "accepted" if receiver.records else "filtered",
                    }) + "\n")
        self.facts[f"{fmt}_canonical_filtered_resume"] = True
        self.facts[f"{fmt}_canonical_progress_read"] = True

    def exercise_projection_only(self, fmt):
        """Keep the unregistered control independent of the delivery-loss fixtures."""
        label = f"{fmt}-projection-only"
        storage = self.root / label
        scope = [storage, TENANT, REPOSITORY, "--trusted-local"]
        fmt_args = ["--object-format", fmt]
        compact = ["webhook", "compact", *scope, "--principal", PRINCIPAL,
                   "--settle-projection", *fmt_args]
        self.run(label + "-init", ["init", storage, TENANT, REPOSITORY, fmt])
        self.run(label + "-issue", ["issue", "open", *scope[:3], "1", "--trusted-local",
                 "--principal", PRINCIPAL, "--idempotency-key", label,
                 "--expected-version", "0", "--title", "Projection only", "--body", "Control", *fmt_args])

        def snapshot():
            return json.loads(self.run(label + "-outbox", ["webhook", "outbox", *scope, *fmt_args]))

        pinned = snapshot()
        assert len(pinned["entries"]) == 1
        self.run(label + "-unsupported-pin", [*compact, "--expected-head", "alg:1:deadbeef"], 2)
        assert "--expected-head" in self.last_stderr and snapshot() == pinned
        projected = json.loads(self.run(label + "-unregistered", compact))
        assert projected["compacted_entries"] == 1 and not snapshot()["entries"]
        self.facts[f"{fmt}_compact_projection_only"] = True

    def exercise_compaction(self, fmt, count):
        """Run compact before first dispatch or between successful sweeps."""
        label = f"{fmt}-compact-{count}"
        storage = self.root / label
        scope = [storage, TENANT, REPOSITORY, "--trusted-local"]
        fmt_args = ["--object-format", fmt]
        compact = ["webhook", "compact", *scope, "--principal", PRINCIPAL, *fmt_args]
        self.run(label + "-init", ["init", storage, TENANT, REPOSITORY, fmt])

        def snapshot():
            return json.loads(self.run(label + "-outbox", ["webhook", "outbox", *scope, *fmt_args]))

        with contextlib.closing(Receiver()) as receiver:
            self.run(label + "-register", ["webhook", "register", *scope, "--id", "74",
                     "--url", receiver.url, "--secret", SECRET.hex(), "--permissive-for-tests"])
            expected = []
            for number in range(1, count + 1):
                self.run(label + "-issue", ["issue", "open", *scope[:3], number, "--trusted-local",
                         "--principal", PRINCIPAL, "--idempotency-key", f"{label}-{number}",
                         "--expected-version", "0", "--title", "Webhook compaction probe",
                         "--body", "Private fixture text", *fmt_args])
                before = snapshot()
                entry, = [e for e in before["entries"] if e["delivery_id"] not in expected]
                expected.append(entry["delivery_id"])
                if number == (count + 1) // 2:
                    plain = json.loads(self.run(label + "-plain", compact))
                    assert plain["compacted"] is False and snapshot() == before
                    code, output = self.run_status(label + "-settle", [*compact, "--settle-projection"], (0, 2))
                    refusal = self.last_stderr
                    unchanged = snapshot() == before
                self.run(label + "-dispatch", ["webhook", "dispatch", *scope, "--id", "74",
                         "--destination", entry["destination"], "--at-least-once",
                         "--permissive-for-tests", *fmt_args])
            delivered = []
            for request in receiver.records:
                headers = {k.lower(): v for k, v in request["headers"].items()}
                signature = hmac.new(SECRET, request["body"], hashlib.sha256).hexdigest()
                assert hmac.compare_digest(headers["x-frankengit-signature-256"], "sha256=" + signature)
                assert headers["x-frankengit-attempt"] == "1"
                delivered.append(headers["x-frankengit-delivery"])
            retained = {row["delivery_id"] for row in snapshot()["entries"]}
            with (self.root / "compaction.ndjson").open("a", encoding="utf-8") as evidence:
                for sequence, key in enumerate(expected, start=1):
                    evidence.write(json.dumps({
                        "schema": "frankengit.e2e.v1", "kind": "webhook_compaction",
                        "format": fmt, "scenario": label, "fixture_sequence": sequence,
                        "webhook": 74, "attempts_observed": delivered.count(key),
                        "state": "retained" if key in retained else "absent",
                        "compact_exit": code, "head_and_entries_unchanged": unchanged,
                    }) + "\n")
            assert delivered == expected, (label, len(delivered), "received of", count)
            assert retained == set(expected)
            assert code == 2 and not output and unchanged
            assert "webhook 74" in refusal and f"retained={(count + 1) // 2} " in refusal
            assert not any(key in refusal for key in expected)
            assert SECRET.hex() not in refusal and "Private fixture text" not in refusal
        self.facts[f"{fmt}_compact_preserves_{count}"] = True

    def exercise(self, fmt):
        storage = self.root / f"node-{fmt}"
        scope = [storage, TENANT, REPOSITORY, "--trusted-local"]
        format_args = ["--object-format", fmt]

        def command(label, verb, extra=(), expected=0, formatted=True):
            return json.loads(self.run(f"{fmt}-{label}", ["webhook", *verb, *scope,
                              *extra, *(format_args if formatted else [])], expected))

        def register(identifier, url, permissive=True, expected=0):
            self.run(f"{fmt}-register-{identifier}", ["webhook", "register", *scope,
                     "--id", identifier, "--url", url, "--secret", SECRET.hex(),
                     *(["--permissive-for-tests"] if permissive else [])], expected)

        self.run(f"{fmt}-init", ["init", storage, TENANT, REPOSITORY, fmt])
        self.run(f"{fmt}-issue", ["issue", "open", *scope[:3], "1", "--trusted-local",
                 "--principal", PRINCIPAL, "--idempotency-key", f"webhook-{fmt}",
                 "--expected-version", "0", "--title", "A committed issue",
                 "--body", "Exact canonical bytes: \u03c0\n", *format_args])
        before = command("outbox", ["outbox"])
        assert before["node_closed"] and len(before["entries"]) == 1
        entry = before["entries"][0]
        selection = ["--delivery-id", entry["delivery_id"], "--destination", entry["destination"]]
        inspected = command("inspect", ["inspect"], selection)
        assert inspected["source_head"] == before["source_head"]
        assert inspected["node_closed"] and not inspected["sent"] and not inspected["settled"]
        with contextlib.ExitStack() as owned:
            receiver = Receiver(self.root / f"{fmt}-receiver.jsonl")
            owned.callback(receiver.close)
            for identifier, url in ((101, "http://169.254.169.254/latest/meta-data"),
                                    (102, "http://10.0.0.1/hook"), (103, receiver.url)):
                register(identifier, url, permissive=False, expected=2)
            register(1, receiver.url)
            registrations = command("list", ["list"], formatted=False)
            assert any(row["id"] == 1 for row in registrations["webhooks"])
            self.facts[f"{fmt}_ssrf_twins"] = True
            selected = ["--id", "1", *selection, "--permissive-for-tests"]
            self.run(f"{fmt}-missing-consent", ["webhook", "deliver", *scope,
                     *selected, *format_args], 2)
            for ordinal in (0, 17):
                self.run(f"{fmt}-ordinal-{ordinal}", ["webhook", "deliver", *scope,
                         *selected, "--at-least-once", "--attempt", ordinal, *format_args], 2)
            assert not receiver.records, "refused delivery reached receiver"
            selected += ["--at-least-once"]
            first = command("deliver", ["deliver"], [*selected, "--attempt", "1"])
            assert first["verdict"] == "Accepted" and first["node_closed"]
            assert not first["canonical_settled"] and not first["automatic_retry"]
            body = receiver.check(0, SECRET, inspected, 1)
            command("rotate", ["rotate"], ["--id", "1", "--new-secret", ROTATED.hex(),
                    "--window-secs", "3600"], formatted=False)
            second = command("deliver-retry", ["deliver"], [*selected, "--attempt", "2"])
            assert second["verdict"] == "Accepted", "2xx is not duplicate suppression"
            assert receiver.check(1, ROTATED, inspected, 2) == body
            self.facts[f"{fmt}_canonical_hmac_rotation"] = True
            self.facts[f"{fmt}_refusal_before_send"] = True

            # Retain a bound, non-listening port throughout the refusal drill.
            down = owned.enter_context(socket.socket())
            down.bind(("127.0.0.1", 0))
            register(4, f"http://127.0.0.1:{down.getsockname()[1]}/hook")
            failed = ["--id", "4", *selection, "--at-least-once", "--permissive-for-tests"]
            transient = command("down-first", ["deliver"], [*failed, "--attempt", "1"], 1)
            terminal = command("down-final", ["deliver"], [*failed, "--attempt", "5"], 2)
            assert transient["verdict"] == "TransientFailure"
            assert terminal["verdict"] == "PermanentRejection"
            self.run(f"{fmt}-replay-reset", ["webhook", "dead-letter", "replay", *scope,
                     *failed, "--attempt", "1", *format_args], 2)
            replay = command("down-replay", ["dead-letter", "replay"], failed, 2)
            assert replay["replay"] and replay["attempt"] == 6 and not replay["canonical_settled"]
            letters = command("dead-letters", ["dead-letter", "list"], formatted=False)
            assert any(row["webhook_id"] == 4 and row["delivery_id"] == entry["delivery_id"]
                       and row["attempts"] == 6 for row in letters["dead_letters"])
            self.facts[f"{fmt}_down_retry_dead_letter"] = True

            register(5, receiver.url)
            receiver.status = 503
            rejected = ["--id", "5", *selection, "--at-least-once", "--permissive-for-tests"]
            result = command("http-final", ["deliver"], [*rejected, "--attempt", "5"], 2)
            assert result["verdict"] == "PermanentRejection"
            receiver.check(2, SECRET, inspected, 5)
            receiver.status = 200
            result = command("http-replay", ["dead-letter", "replay"], rejected)
            assert result["replay"] and result["attempt"] == 6 and result["diagnostic_retained"]
            assert result["verdict"] == "Accepted" and not result["canonical_settled"]
            receiver.check(3, SECRET, inspected, 6)
            self.facts[f"{fmt}_live_replay"] = True

            register(2, receiver.url)
            register(3, receiver.url)
            fanout = ["webhook", "dispatch", "fanout", *scope,
                      "--route", f"2:{entry['destination']}", "--route", f"3:{entry['destination']}",
                      "--at-least-once", "--permissive-for-tests", *format_args]

            def sweep(label, extra, expected):
                raw = self.run(f"{fmt}-{label}", [*fanout, *extra], expected)
                records = [json.loads(line) for line in raw.splitlines()]
                assert records and all(row["canonical_settled"] is False for row in records)
                assert records[-1]["type"] == "webhook_fanout_sweep"
                return records[-1]

            limited = sweep("fanout-one", ["--max-total-deliveries", "1"], 1)
            assert limited["attempts"] == limited["accepted"] == 1 and limited["pending"] == 1
            assert len(receiver.records) == 5
            resumed = sweep("fanout-resume", [], 0)
            # Accepted includes retained successes; attempts counts new sends.
            assert resumed["attempts"] == 1 and resumed["accepted"] == 2
            assert len(receiver.records) == 6
            receiver.check(4, SECRET, inspected, 1)
            receiver.check(5, SECRET, inspected, 1)
            restarted = sweep("fanout-restart", [], 0)
            assert restarted["attempts"] == 0 and restarted["accepted"] == 2
            assert len(receiver.records) == 6
            self.facts[f"{fmt}_fanout_restart_budget"] = True
            assert command("outbox-after", ["outbox"]) == before, "canonical state changed"
            self.facts[f"{fmt}_canonical_unsettled"] = True
            (self.root / f"{fmt}-receiver.json").write_text(json.dumps([
                {**record, "body": record["body"].decode("utf-8")}
                for record in receiver.records], indent=2) + "\n", encoding="utf-8")
            self.exercise_canonical(fmt, legacy_storage=storage, legacy_outbox=before)

    def exercise_canonical(self, fmt, legacy_storage, legacy_outbox):
        storage = self.root / f"node-canonical-{fmt}"
        scope = [storage, TENANT, REPOSITORY, "--trusted-local"]
        format_args = ["--object-format", fmt]

        def command(label, verb, extra=(), expected=0, formatted=True):
            return json.loads(self.run(f"{fmt}-canon-{label}", ["webhook", *verb, *scope,
                              *extra, *(format_args if formatted else [])], expected))

        def register(identifier, url, permissive=True, expected=0):
            self.run(f"{fmt}-canon-register-{identifier}", ["webhook", "register", *scope,
                     "--id", identifier, "--url", url, "--secret", SECRET.hex(),
                     *(["--permissive-for-tests"] if permissive else [])], expected)

        def open_issue(number, key_suffix, title):
            self.run(f"{fmt}-canon-issue-{number}", ["issue", "open", *scope[:3], str(number),
                     "--trusted-local", "--principal", PRINCIPAL,
                     "--idempotency-key", f"canonical-{fmt}-{key_suffix}",
                     "--expected-version", "0", "--title", title,
                     "--body", f"Canonical delivery payload #{number}: \u03c0\n", *format_args])

        def dispatch_lines(label, webhook_id, destination, permissive=True, expected=0):
            raw = self.run(f"{fmt}-canon-{label}", [
                "webhook", "dispatch", *scope,
                "--id", str(webhook_id), "--destination", destination,
                "--at-least-once", "--canonical-principal", PRINCIPAL,
                *(["--permissive-for-tests"] if permissive else []),
                *format_args,
            ], expected)
            return [json.loads(line) for line in raw.splitlines() if line.strip()]

        self.run(f"{fmt}-canon-init", ["init", storage, TENANT, REPOSITORY, fmt])
        with contextlib.ExitStack() as owned:
            receiver = Receiver(self.root / f"{fmt}-canonical-receiver.jsonl")
            owned.callback(receiver.close)

            # 1. Positive: canonical dispatch settles RCR, advances head, retires active slot,
            #    and authenticates retired receipt via fg webhook receipt.
            open_issue(1, "ack", "Canonical settled issue")
            before = command("outbox-1", ["outbox"])
            assert before["node_closed"] and len(before["entries"]) == 1
            entry1 = before["entries"][0]
            sel1 = ["--delivery-id", entry1["delivery_id"], "--destination", entry1["destination"]]
            inspected1 = command("inspect-1", ["inspect"], sel1)
            register(10, receiver.url)
            lines = dispatch_lines("dispatch-ack", 10, entry1["destination"], permissive=True, expected=0)
            assert len(lines) == 2
            delivery_row, sweep_row = lines
            assert delivery_row["type"] == "webhook_dispatch_canonical"
            assert delivery_row["delivery_id"] == entry1["delivery_id"]
            assert delivery_row["attempts"] == 1
            assert delivery_row["canonical_settled"] is True
            assert delivery_row["active_retired"] is True
            assert sweep_row["type"] == "webhook_dispatch_canonical_sweep"
            assert sweep_row["attempts"] == 1 and sweep_row["accepted_routes"] == 1
            assert sweep_row["node_closed"] is True
            receiver.check(0, SECRET, inspected1, 1)
            after1 = command("outbox-1-after", ["outbox"])
            assert after1["source_head"] != before["source_head"], "canonical head did not advance"
            assert after1["entries"] == [], "settled entry was not retired from active outbox"
            receipt1 = command("receipt-1", ["receipt"], sel1)
            assert receipt1["retired"] is True and receipt1["canonical_settled"] is True
            assert receipt1["disposition"] == "acknowledged"
            assert receipt1["payload_root"] == entry1["payload_root"]
            assert bytes.fromhex(receipt1["canonical_frame_hex"])
            # Idempotent second sweep sends zero new requests and leaves authority head unchanged.
            idle_lines = dispatch_lines("dispatch-idle", 10, entry1["destination"], permissive=True, expected=0)
            assert len(idle_lines) == 1 and idle_lines[0]["attempts"] == 0
            assert len(receiver.records) == 1
            assert command("outbox-1-idle", ["outbox"])["source_head"] == after1["source_head"]
            self.facts[f"{fmt}_canonical_dispatch_settle_retire"] = True

            # 2. Refusal twins: strict SSRF refuses without TCP connect and canonically retires
            #    as terminally_refused; legacy journal observation refuses retroactive claim.
            open_issue(2, "ssrf", "Canonical strict SSRF refusal")
            before2 = command("outbox-2", ["outbox"])
            assert len(before2["entries"]) == 1
            entry2 = before2["entries"][0]
            sel2 = ["--delivery-id", entry2["delivery_id"], "--destination", entry2["destination"]]
            ssrf_sock = owned.enter_context(socket.socket())
            ssrf_sock.bind(("127.0.0.1", 0))
            ssrf_sock.listen(1)
            ssrf_sock.setblocking(False)
            register(11, f"http://127.0.0.1:{ssrf_sock.getsockname()[1]}/hook", permissive=True)
            ssrf_lines = dispatch_lines("dispatch-ssrf", 11, entry2["destination"], permissive=False, expected=2)
            assert len(ssrf_lines) == 2
            assert ssrf_lines[0]["canonical_settled"] is True and ssrf_lines[0]["active_retired"] is True
            assert ssrf_lines[1]["rejected_routes"] == 1
            try:
                conn, _ = ssrf_sock.accept()
                conn.close()
                raise AssertionError("strict SSRF canonical dispatch opened a loopback connection")
            except BlockingIOError:
                pass
            after2 = command("outbox-2-after", ["outbox"])
            assert after2["source_head"] != before2["source_head"]
            assert after2["entries"] == []
            receipt2 = command("receipt-2", ["receipt"], sel2)
            assert receipt2["retired"] is True and receipt2["disposition"] == "terminally_refused"
            dl2 = command("dl-ssrf", ["dead-letter", "list"], formatted=False)
            assert any(row["webhook_id"] == 11 and row["delivery_id"] == entry2["delivery_id"]
                       for row in dl2["dead_letters"])
            # Legacy journal observation on legacy_storage refuses retroactive canonical claim.
            legacy_scope = [legacy_storage, TENANT, REPOSITORY, "--trusted-local"]
            legacy_dest = legacy_outbox["entries"][0]["destination"]
            self.run(f"{fmt}-canon-legacy-refusal", [
                "webhook", "dispatch", *legacy_scope,
                "--id", "2", "--destination", legacy_dest,
                "--at-least-once", "--canonical-principal", PRINCIPAL,
                "--permissive-for-tests", *format_args,
            ], expected=2)
            assert "legacy journal observation" in self.last_stderr, self.last_stderr
            legacy_after = json.loads(self.run(f"{fmt}-canon-legacy-check", [
                "webhook", "outbox", *legacy_scope, *format_args,
            ]))
            assert legacy_after["source_head"] == legacy_outbox["source_head"]
            self.facts[f"{fmt}_canonical_ssrf_and_legacy_refusal"] = True

            # 3. Non-2xx permanent rejection + guarded canonical dead-letter replay +
            #    stale-head EvidenceStale refusal + lost-response idempotent recovery.
            open_issue(3, "replay", "Canonical non-2xx and guarded replay")
            before3 = command("outbox-3", ["outbox"])
            assert len(before3["entries"]) == 1
            entry3 = before3["entries"][0]
            sel3 = ["--delivery-id", entry3["delivery_id"], "--destination", entry3["destination"]]
            inspected3 = command("inspect-3", ["inspect"], sel3)
            register(12, receiver.url)
            receiver.status = 400
            fail_lines = dispatch_lines("dispatch-400", 12, entry3["destination"], permissive=True, expected=2)
            assert len(fail_lines) == 2
            assert fail_lines[0]["attempts"] == 1
            assert fail_lines[0]["canonical_settled"] is True and fail_lines[0]["active_retired"] is True
            assert fail_lines[1]["rejected_routes"] == 1
            receiver.check(1, SECRET, inspected3, 1)
            after3_fail = command("outbox-3-fail", ["outbox"])
            assert after3_fail["source_head"] != before3["source_head"]
            assert after3_fail["entries"] == []
            receipt3_orig = command("receipt-3-orig", ["receipt"], sel3)
            assert receipt3_orig["disposition"] == "terminally_refused"
            receiver.status = 200
            replay_base = [
                "--id", "12", *sel3, "--at-least-once",
                "--canonical-principal", PRINCIPAL, "--permissive-for-tests",
            ]
            # Stale expected-head refuses with EvidenceStale without contacting receiver.
            self.run(f"{fmt}-canon-replay-stale", [
                "webhook", "dead-letter", "replay", *scope, *replay_base,
                "--replay-key", "canonical-replay-1",
                "--expected-head", before3["snapshot_token"], *format_args,
            ], expected=2)
            assert "EvidenceStale" in self.last_stderr, self.last_stderr
            assert len(receiver.records) == 2
            assert command("outbox-3-stale", ["outbox"])["source_head"] == after3_fail["source_head"]
            # Permitted canonical replay at current head settles and retires new delivery ID.
            replayed = command("replay-ok", ["dead-letter", "replay"], [
                *replay_base, "--replay-key", "canonical-replay-1",
                "--expected-head", after3_fail["snapshot_token"],
            ], expected=0)
            assert replayed["type"] == "webhook_replay_canonical"
            assert replayed["original_delivery_id"] == entry3["delivery_id"]
            replay_id = replayed["delivery_id"]
            assert replay_id != entry3["delivery_id"]
            assert replayed["attempts"] == 1
            assert replayed["canonical_settled"] is True and replayed["active_retired"] is True
            assert replayed["original_diagnostic_retained"] is True and replayed["node_closed"] is True
            assert replayed["result_head"] != after3_fail["source_head"]
            receiver.check(2, SECRET, inspected3, 1, delivery_id=replay_id)
            assert command("outbox-3-replayed", ["outbox"])["entries"] == []
            receipt3_replay = command("receipt-3-replay", ["receipt"], [
                "--delivery-id", replay_id, "--destination", entry3["destination"],
            ])
            assert receipt3_replay["disposition"] == "acknowledged" and receipt3_replay["retired"] is True
            # Lost-response idempotent recovery with original key and now-old expected-head.
            recovered = command("replay-recover", ["dead-letter", "replay"], [
                *replay_base, "--replay-key", "canonical-replay-1",
                "--expected-head", after3_fail["snapshot_token"],
            ], expected=0)
            assert recovered["delivery_id"] == replay_id and recovered["attempts"] == 0
            assert recovered["active_retired"] is True
            assert len(receiver.records) == 3
            # Genuinely new replay key under stale expected-head still refuses with EvidenceStale.
            self.run(f"{fmt}-canon-replay-stale-new", [
                "webhook", "dead-letter", "replay", *scope, *replay_base,
                "--replay-key", "canonical-replay-2",
                "--expected-head", after3_fail["snapshot_token"], *format_args,
            ], expected=2)
            assert "EvidenceStale" in self.last_stderr, self.last_stderr
            assert len(receiver.records) == 3
            self.facts[f"{fmt}_canonical_non2xx_and_guarded_replay"] = True

            # 4. Canonical fanout partial-budget pause & resume: route 14's ack cannot retire
            #    owed route 15; resuming sends only route 15, then settles & retires active slot.
            open_issue(4, "fanout", "Canonical multi-route fanout")
            before4 = command("outbox-4", ["outbox"])
            assert len(before4["entries"]) == 1
            entry4 = before4["entries"][0]
            sel4 = ["--delivery-id", entry4["delivery_id"], "--destination", entry4["destination"]]
            inspected4 = command("inspect-4", ["inspect"], sel4)
            register(14, receiver.url)
            register(15, receiver.url)
            fanout_cmd = [
                "webhook", "dispatch", "fanout", *scope,
                "--route", f"14:{entry4['destination']}",
                "--route", f"15:{entry4['destination']}",
                "--at-least-once", "--canonical-principal", PRINCIPAL,
                "--permissive-for-tests", *format_args,
            ]
            raw_part = self.run(f"{fmt}-canon-fanout-one", [*fanout_cmd, "--max-total-deliveries", "1"], 1)
            part_lines = [json.loads(line) for line in raw_part.splitlines() if line.strip()]
            assert len(part_lines) == 2
            assert part_lines[0]["delivery_id"] == entry4["delivery_id"]
            assert part_lines[0]["canonical_settled"] is False and part_lines[0]["active_retired"] is False
            assert part_lines[1]["type"] == "webhook_dispatch_canonical_sweep"
            assert part_lines[1]["attempts"] == 1 and part_lines[1]["accepted_routes"] == 1
            assert part_lines[1]["pending_routes"] == 1
            partial = command("outbox-4-part", ["outbox"])
            assert len(partial["entries"]) == 1
            compact = ["webhook", "compact", *scope, "--principal", PRINCIPAL, "--settle-projection", *format_args]
            self.run(f"{fmt}-canon-compact-partial", compact, 2)
            assert "ObligationsOutstanding" in self.last_stderr
            assert entry4["delivery_id"] not in self.last_stderr
            assert command("outbox-4-kept", ["outbox"]) == partial
            raw_done = self.run(f"{fmt}-canon-fanout-resume", fanout_cmd, 0)
            done_lines = [json.loads(line) for line in raw_done.splitlines() if line.strip()]
            assert len(done_lines) == 2
            assert done_lines[0]["delivery_id"] == entry4["delivery_id"]
            assert done_lines[0]["canonical_settled"] is True and done_lines[0]["active_retired"] is True
            assert done_lines[1]["attempts"] == 1 and done_lines[1]["accepted_routes"] == 2
            assert command("outbox-4-done", ["outbox"])["entries"] == []
            assert json.loads(self.run(f"{fmt}-canon-compact-done", compact))["compacted"] is False
            receiver.check(3, SECRET, inspected4, 1)
            receiver.check(4, SECRET, inspected4, 1)
            receipt4 = command("receipt-4", ["receipt"], sel4)
            assert receipt4["disposition"] == "acknowledged" and receipt4["retired"] is True
            self.facts[f"{fmt}_canonical_fanout_budget_resume"] = True

            # 5. Canonical receiver-down retry-exhaustion drill (FG-046 acceptance 4):
            #    commit proceeds unaffected while receiver is down, canonical outbox
            #    obligation retries across the bounded 5-attempt schedule with backoff,
            #    settles as terminally_refused, retires from the active outbox, and
            #    records dead-letter evidence at attempts == 5.
            down_canon = owned.enter_context(socket.socket())
            down_canon.bind(("127.0.0.1", 0))
            down_port = down_canon.getsockname()[1]
            open_issue(6, "down-retry", "Canonical receiver-down retry drill")
            before6 = command("outbox-6", ["outbox"])
            assert before6["node_closed"] and len(before6["entries"]) == 1
            entry6 = before6["entries"][0]
            sel6 = ["--delivery-id", entry6["delivery_id"], "--destination", entry6["destination"]]
            register(16, f"http://127.0.0.1:{down_port}/hook")

            first_down = dispatch_lines(
                "dispatch-down-1", 16, entry6["destination"], permissive=True, expected=1
            )
            assert len(first_down) == 2
            assert first_down[0]["delivery_id"] == entry6["delivery_id"]
            assert first_down[0]["attempts"] == 1
            assert first_down[0]["canonical_settled"] is False
            assert first_down[0]["active_retired"] is False
            assert first_down[1]["attempts"] == 1 and first_down[1]["pending_routes"] == 1
            assert len(command("outbox-6-attempt1", ["outbox"])["entries"]) == 1
            dl_mid = command("dl-down-mid", ["dead-letter", "list"], formatted=False)
            assert not any(
                row["webhook_id"] == 16 and row["delivery_id"] == entry6["delivery_id"]
                for row in dl_mid["dead_letters"]
            ), "dead-letter recorded before retry exhaustion"

            total_attempts = first_down[0]["attempts"]
            backoff_waits = 0
            settled_rows = None
            deadline = time.monotonic() + 45.0
            sweep_num = 1
            down_cmd = [
                "webhook", "dispatch", *scope,
                "--id", "16", "--destination", entry6["destination"],
                "--at-least-once", "--canonical-principal", PRINCIPAL,
                "--permissive-for-tests", *format_args,
            ]
            while time.monotonic() < deadline:
                sweep_num += 1
                rc, raw_out = self.run_status(
                    f"{fmt}-canon-dispatch-down-{sweep_num}", down_cmd, (1, 2)
                )
                rows = [json.loads(line) for line in raw_out.splitlines() if line.strip()]
                assert len(rows) == 2, rows
                assert rows[0]["delivery_id"] == entry6["delivery_id"]
                total_attempts += rows[0]["attempts"]
                if rc == 2:
                    settled_rows = rows
                    break
                assert rows[0]["canonical_settled"] is False
                assert rows[0]["active_retired"] is False
                assert rows[1]["pending_routes"] == 1
                if rows[0]["attempts"] == 0:
                    backoff_waits += 1
                time.sleep(0.25)

            assert settled_rows is not None, "canonical receiver-down drill timed out before exhaustion"
            assert total_attempts == 5, f"expected 5 canonical attempts, got {total_attempts}"
            assert backoff_waits >= 1, "expected canonical backoff to hold off at least one sweep"
            assert settled_rows[0]["canonical_settled"] is True
            assert settled_rows[0]["active_retired"] is True
            assert settled_rows[1]["rejected_routes"] == 1
            after6 = command("outbox-6-after", ["outbox"])
            assert after6["source_head"] != before6["source_head"]
            assert after6["entries"] == []
            receipt6 = command("receipt-6", ["receipt"], sel6)
            assert receipt6["retired"] is True and receipt6["canonical_settled"] is True
            assert receipt6["disposition"] == "terminally_refused"
            assert receipt6["payload_root"] == entry6["payload_root"]
            exhausted = command("progress-6", ["progress"], sel6)
            failed, = exhausted["routes"]
            assert exhausted["finished"] and failed["state"] == "undeliverable"
            assert failed["attempt_ordinal"] == failed["attempt_limit"] == total_attempts
            dl6 = command("dl-down-after", ["dead-letter", "list"], formatted=False)
            assert any(
                row["webhook_id"] == 16
                and row["delivery_id"] == entry6["delivery_id"]
                and row["attempts"] == 5
                for row in dl6["dead_letters"]
            ), dl6
            issue6 = json.loads(self.run(f"{fmt}-canon-issue-6-show", [
                "issue", "show", *scope[:3], "6", "--trusted-local", *format_args,
            ]))
            assert issue6["found"] is True
            assert issue6["issue"]["number"] == 6
            assert issue6["issue"]["title"] == "Canonical receiver-down retry drill"
            self.facts[f"{fmt}_canonical_down_retry_dead_letter"] = True

            # 6. Ambiguous missing HTTP reply escalates (exit 3), stays active/unretired,
            #    never automatically resends, and recovers via explicit canonical replay.
            open_issue(5, "escalated", "Canonical missing reply escalation")
            before5 = command("outbox-5", ["outbox"])
            assert len(before5["entries"]) == 1
            entry5 = before5["entries"][0]
            sel5 = ["--delivery-id", entry5["delivery_id"], "--destination", entry5["destination"]]
            inspected5 = command("inspect-5", ["inspect"], sel5)
            register(13, receiver.url)
            receiver.status = None
            esc_lines = dispatch_lines("dispatch-drop", 13, entry5["destination"], permissive=True, expected=3)
            assert len(esc_lines) == 2
            assert esc_lines[0]["attempts"] == 1
            assert esc_lines[0]["canonical_settled"] is True and esc_lines[0]["active_retired"] is False
            assert esc_lines[1]["unknown_routes"] == 1
            after5_esc = command("outbox-5-esc", ["outbox"])
            assert after5_esc["source_head"] != before5["source_head"]
            assert len(after5_esc["entries"]) == 1
            uncertain = command("progress-5", ["progress"], sel5)
            unknown, = uncertain["routes"]
            assert uncertain["finished"] and unknown["state"] == "indeterminate"
            assert uncertain["progress_root"] == esc_lines[0]["progress_root"]
            assert len(receiver.records) == 6
            # Re-running dispatcher never automatically resends an escalated delivery.
            esc_again = dispatch_lines("dispatch-drop-again", 13, entry5["destination"], permissive=True, expected=3)
            assert len(esc_again) == 2 and esc_again[0]["attempts"] == 0
            assert esc_again[1]["attempts"] == 0 and esc_again[1]["unknown_routes"] == 1
            assert len(receiver.records) == 6
            assert command("outbox-5-still-esc", ["outbox"])["source_head"] == after5_esc["source_head"]
            # Operator explicitly replays the escalated delivery after restoring receiver.
            receiver.status = 200
            esc_replay = command("replay-escalated", ["dead-letter", "replay"], [
                "--id", "13", *sel5, "--at-least-once",
                "--canonical-principal", PRINCIPAL, "--replay-key", "escalated-replay-1",
                "--expected-head", after5_esc["snapshot_token"], "--permissive-for-tests",
            ], expected=0)
            assert esc_replay["original_delivery_id"] == entry5["delivery_id"]
            assert esc_replay["attempts"] == 1
            assert esc_replay["canonical_settled"] is True and esc_replay["active_retired"] is True
            receiver.check(6, SECRET, inspected5, 1, delivery_id=esc_replay["delivery_id"])
            self.facts[f"{fmt}_canonical_ambiguous_missing_reply_escalates"] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", required=True, type=pathlib.Path)
    parser.add_argument("--summary", required=True, type=pathlib.Path)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=False)
    campaign, complete = Campaign(args.fg, args.work), False
    failed = []
    try:
        for fmt in ("sha1", "sha256"):
            # Each case owns a fresh store and closes its receivers on return.
            # Preserve independent mismatches, but stop on infrastructure or
            # cleanup errors. Never publish a complete run after any failure.
            for name, case, params in (
                ("filtered-resume", campaign.exercise_filtered_resume, ()),
                ("compact-1", campaign.exercise_compaction, (1,)),
                ("compact-3", campaign.exercise_compaction, (3,)),
                ("projection-only", campaign.exercise_projection_only, ()),
                ("delivery", campaign.exercise, ()),
            ):
                try:
                    case(fmt, *params)
                except AssertionError:
                    failed.append({"format": fmt, "case": name, "last_command": campaign.counter})
                    print(f"webhook case failed: {fmt}/{name}", file=sys.stderr)
                    traceback.print_exc()
        if failed:
            raise SystemExit(f"{len(failed)} webhook cases failed")
        complete = True
    finally:
        args.summary.write_text(json.dumps({"complete": complete, "facts": campaign.facts,
                                           "commands": campaign.counter, "failed_cases": failed},
                                          indent=2) + "\n",
                                encoding="utf-8")


if __name__ == "__main__":
    main()
