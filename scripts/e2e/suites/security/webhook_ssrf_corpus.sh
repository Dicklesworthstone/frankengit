#!/usr/bin/env bash
# FG-046b — Webhook SSRF, DNS rebinding, and retry adversarial corpus evidence campaign.
#
# Asserts:
# 1. SSRF probes (metadata, loopback, private IPv4, link-local/ULA/NAT64 IPv6,
#    credentials, non-HTTP schemes) are refused with BOTH exit 2 AND exact typed
#    `{"type":"webhook_error",...}` refusal causes (never accepting arbitrary crashes
#    or silenced stderr); zero internal-target deliveries.
# 2. Permitted public targets are accepted.
# 3. Dual-secret rotation window: both secrets valid during window, then prior secret expires.
# 4. In-engine webhook delivery, retry non-fabrication, SSRF dead-lettering, and live
#    DNS-rebinding-across-retries tests execute and pass in `fgit-node`.
# 5. Receiver-down drill: unreachable receiver reaches typed terminal failure with dead-letter entry.
# 6. Emits per-probe NDJSON verdicts artifact.
#
# Suite logic uses Bash. The declared Python helper handles Cargo receipts.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=/dev/null
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

main() {
  local target_dir="${CARGO_TARGET_DIR}"
  local artifact_dir
  local verdict_ndjson
  local test_exit=0
  local test_output=''
  local forge_passed=0

  fge_phase setup
  fge_context bead frankengit-fg046b-webhook-ssrf-rdro
  fge_context suite webhook-ssrf-corpus
  fge_context evidence_class local_exact
  fge_context non_claim 'Adversarial validation runs within sandboxed pure-Rust engine; does not claim live WAN public internet connectivity.'

  artifact_dir="$(fge_tempdir webhook-ssrf-corpus)"
  verdict_ndjson="$artifact_dir/webhook_ssrf_verdicts.ndjson"
  : >"$verdict_ndjson"

  local repo_dir="$artifact_dir/repo"
  mkdir -p "$repo_dir"
  local tenant_id="00000000000000000000000000000001"
  local repo_id="00000000000000000000000000000002"
  local secret_v1="0123456789abcdef0123456789abcdef"
  local secret_v2="fedcba9876543210fedcba9876543210"

  local fg_bin="${FG_BIN:-}"
  if [[ -z "$fg_bin" ]]; then
    fge_run_ok fg-build env CARGO_TARGET_DIR="$target_dir" \
      cargo build --locked -p fgit-cli --bin fg
    fg_bin="$target_dir/debug/fg"
  fi
  "$fg_bin" init "$repo_dir" "$tenant_id" "$repo_id" sha1 >/dev/null

  fge_phase action

  # 1. Run fgit-forge integration test target: webhook_ssrf_corpus
  fge_cargo_test webhook-ssrf-rust-corpus \
    -p fgit-forge --test webhook_ssrf_corpus -- --nocapture || test_exit=$?
  if [[ -n "${FGE_TEST_STDOUT_FILE:-}" && -f "${FGE_TEST_STDOUT_FILE}" ]]; then
    fge_artifact "$FGE_TEST_STDOUT_FILE" webhook-ssrf-corpus-stdout
    test_output="$(<"$FGE_TEST_LOG")"
  fi
  if [[ -n "${FGE_TEST_STDERR_FILE:-}" && -f "${FGE_TEST_STDERR_FILE}" ]]; then
    fge_artifact "$FGE_TEST_STDERR_FILE" webhook-ssrf-corpus-stderr
  fi
  forge_passed="$(printf '%s\n' "$test_output" | grep -c '^test .* ok$' || true)"

  record_verdict() {
    local probe_id="$1"
    local category="$2"
    local url="$3"
    local expected="$4"
    local actual="$5"
    local verdict="$6"
    printf '{"schema":"frankengit.security.webhook_ssrf_verdict.v1","id":"%s","category":"%s","url":"%s","expected":"%s","actual":"%s","verdict":"%s"}\n' \
      "$probe_id" "$category" "$url" "$expected" "$actual" "$verdict" >>"$verdict_ndjson"
  }

  # Helper: run CLI SSRF probe capturing stdout+stderr and asserting BOTH exit 2
  # AND exact typed JSON `"type":"webhook_error"` + refusal cause token.
  run_typed_ssrf_probe() {
    local probe_id="$1"
    local category="$2"
    local hook_id="$3"
    local url="$4"
    local expected_token="$5"
    local assert_id="$6"
    local desc="$7"
    local probe_rc=0
    local probe_out=''

    probe_out="$("$fg_bin" webhook register "$repo_dir" "$tenant_id" "$repo_id" --trusted-local \
      --id "$hook_id" --url "$url" --secret "$secret_v1" 2>&1)" || probe_rc=$?

    if [[ "$probe_rc" -eq 2 && "$probe_out" == *'"type":"webhook_error"'* && "$probe_out" == *"$expected_token"* ]]; then
      record_verdict "$probe_id" "$category" "$url" "typed_refusal" "typed_refusal" "pass"
    else
      record_verdict "$probe_id" "$category" "$url" "typed_refusal" "rc=${probe_rc}" "fail"
    fi

    fge_assert_exit "$assert_id" 2 "$probe_rc" "$desc (exit 2)"
    fge_assert_contains "${assert_id}-json" "$probe_out" '"type":"webhook_error"' \
      "$desc emits structured webhook_error JSON"
    fge_assert_contains "${assert_id}-cause" "$probe_out" "$expected_token" \
      "$desc emits exact typed refusal cause: $expected_token"
  }

  # 2. CLI Adversarial SSRF Probes (typed refusal assertions — zero silenced stderr)
  run_typed_ssrf_probe "SSRF-META-001" "cloud_metadata" 101 \
    "http://169.254.169.254/latest/meta-data" \
    "SSRF blocked for http://169.254.169.254/latest/meta-data: target IPv4 address is in a forbidden private or local range" \
    FG-046B-E2E-010 "CLI refuses cloud metadata target 169.254.169.254"

  run_typed_ssrf_probe "SSRF-LOOP-001" "loopback_ipv4" 102 \
    "http://127.0.0.1:8080/hook" \
    "SSRF blocked for http://127.0.0.1:8080/hook: target IPv4 address is in a forbidden private or local range" \
    FG-046B-E2E-011 "CLI refuses loopback target 127.0.0.1 under strict policy"

  run_typed_ssrf_probe "SSRF-PRIV-010" "rfc1918_class_a" 103 \
    "http://10.0.0.1/webhook" \
    "SSRF blocked for http://10.0.0.1/webhook: target IPv4 address is in a forbidden private or local range" \
    FG-046B-E2E-012 "CLI refuses RFC 1918 Class A private IP 10.0.0.1"

  run_typed_ssrf_probe "SSRF-PRIV-172" "rfc1918_class_b" 104 \
    "http://172.16.0.1/webhook" \
    "SSRF blocked for http://172.16.0.1/webhook: target IPv4 address is in a forbidden private or local range" \
    FG-046B-E2E-013 "CLI refuses RFC 1918 Class B private IP 172.16.0.1"

  run_typed_ssrf_probe "SSRF-PRIV-192" "rfc1918_class_c" 105 \
    "http://192.168.1.1/webhook" \
    "SSRF blocked for http://192.168.1.1/webhook: target IPv4 address is in a forbidden private or local range" \
    FG-046B-E2E-014 "CLI refuses RFC 1918 Class C private IP 192.168.1.1"

  run_typed_ssrf_probe "SSRF-CGNAT-001" "carrier_grade_nat" 106 \
    "http://100.64.0.1/webhook" \
    "SSRF blocked for http://100.64.0.1/webhook: target IPv4 address is in a forbidden private or local range" \
    FG-046B-E2E-015 "CLI refuses carrier grade NAT target 100.64.0.1"

  run_typed_ssrf_probe "SSRF-IP6-LOOP" "ipv6_loopback" 107 \
    "http://[::1]/webhook" \
    "SSRF blocked for http://[::1]/webhook: target IPv6 address is in a forbidden private or local range" \
    FG-046B-E2E-016 "CLI refuses IPv6 loopback [::1]"

  run_typed_ssrf_probe "SSRF-IP6-LL" "ipv6_link_local" 108 \
    "http://[fe80::1]/webhook" \
    "SSRF blocked for http://[fe80::1]/webhook: target IPv6 address is in a forbidden private or local range" \
    FG-046B-E2E-017 "CLI refuses IPv6 link-local [fe80::1]"

  run_typed_ssrf_probe "SSRF-IP6-ULA" "ipv6_unique_local" 109 \
    "http://[fc00::1]/webhook" \
    "SSRF blocked for http://[fc00::1]/webhook: target IPv6 address is in a forbidden private or local range" \
    FG-046B-E2E-018 "CLI refuses IPv6 unique local [fc00::1]"

  run_typed_ssrf_probe "SSRF-IP6-MAPMETA" "ipv6_mapped_metadata" 110 \
    "http://[::ffff:169.254.169.254]/webhook" \
    "SSRF blocked for http://[::ffff:169.254.169.254]/webhook: target IPv6 address is in a forbidden private or local range" \
    FG-046B-E2E-019 "CLI refuses IPv4-mapped IPv6 cloud metadata [::ffff:169.254.169.254]"

  run_typed_ssrf_probe "SSRF-NAT64-LOOP" "nat64_loopback" 111 \
    "http://[64:ff9b::127.0.0.1]/webhook" \
    "SSRF blocked for http://[64:ff9b::127.0.0.1]/webhook: target IPv6 address is in a forbidden private or local range" \
    FG-046B-E2E-020 "CLI refuses NAT64 prefix embedding loopback [64:ff9b::127.0.0.1]"

  run_typed_ssrf_probe "SSRF-AUTH-CREDS" "embedded_credentials" 112 \
    "http://admin:secret@api.example.com/webhook" \
    "embedded credentials (@) not permitted in webhook URLs" \
    FG-046B-E2E-021 "CLI refuses URL with embedded credentials"

  run_typed_ssrf_probe "SSRF-SCHEME-FILE" "unsupported_scheme" 113 \
    "file:///etc/passwd" \
    "unsupported webhook scheme: file" \
    FG-046B-E2E-022 "CLI refuses file:// scheme"

  run_typed_ssrf_probe "SSRF-SCHEME-GOPHER" "unsupported_scheme" 114 \
    "gopher://127.0.0.1:70/" \
    "unsupported webhook scheme: gopher" \
    FG-046B-E2E-023 "CLI refuses gopher:// scheme"

  run_typed_ssrf_probe "SSRF-DEC-META" "decimal_ipv4_encoding" 115 \
    "http://2852039166/latest/meta-data" \
    "numeric decimal IP address representation is forbidden" \
    FG-046B-E2E-023B "CLI refuses decimal-encoded IPv4 metadata target 2852039166"

  run_typed_ssrf_probe "SSRF-HEX-META" "hex_ipv4_encoding" 116 \
    "http://0xa9fea9fe/latest/meta-data" \
    "hexadecimal IP address representation is forbidden" \
    FG-046B-E2E-023C "CLI refuses hex-encoded IPv4 metadata target 0xa9fea9fe"

  run_typed_ssrf_probe "SSRF-OCT-META" "octal_ipv4_encoding" 117 \
    "http://0251.0376.0251.0376/latest/meta-data" \
    "octal IP address notation is forbidden" \
    FG-046B-E2E-023D "CLI refuses octal-encoded IPv4 metadata target 0251.0376.0251.0376"

  # Probe 18: Valid Public Target (Accepted)
  local public_exit=0
  local public_out=''
  public_out="$("$fg_bin" webhook register "$repo_dir" "$tenant_id" "$repo_id" --trusted-local \
    --id 200 --url "https://api.github.com/webhook" --secret "$secret_v1" 2>&1)" || public_exit=$?
  if [ "$public_exit" -eq 0 ] && [[ "$public_out" == *'"type":"webhook_registered"'* ]]; then
    record_verdict "SSRF-VALID-PUB" "public_target" "https://api.github.com/webhook" "accepted" "accepted" "pass"
  else
    record_verdict "SSRF-VALID-PUB" "public_target" "https://api.github.com/webhook" "accepted" "refused" "fail"
  fi

  # Probe 19: Permissive Local Target for Receiver-Down and Rotation Drills (never silence stderr)
  local drill_reg_exit=0
  local drill_reg_out=''
  drill_reg_out="$("$fg_bin" webhook register "$repo_dir" "$tenant_id" "$repo_id" --trusted-local \
    --id 1 --url "http://127.0.0.1:19876/hook" --secret "$secret_v1" --permissive-for-tests 2>&1)" || drill_reg_exit=$?

  # Probe 20: Secret Rotation Window (Dual-Secret Grace Period — never silence stderr)
  local rotate_exit=0
  local rotate_out=''
  rotate_out="$("$fg_bin" webhook rotate "$repo_dir" "$tenant_id" "$repo_id" --trusted-local \
    --id 1 --new-secret "$secret_v2" --window-secs 3600 2>&1)" || rotate_exit=$?
  if [ "$rotate_exit" -eq 0 ] && [[ "$rotate_out" == *'"type":"webhook_secret_rotated"'* ]]; then
    record_verdict "SEC-ROT-001" "secret_rotation" "http://127.0.0.1:19876/hook" "rotated_window" "rotated_window" "pass"
  else
    record_verdict "SEC-ROT-001" "secret_rotation" "http://127.0.0.1:19876/hook" "rotated_window" "rotation_failed" "fail"
  fi

  # Probe 18: In-Engine Webhook Delivery, Retry, SSRF & Live DNS-Rebinding Tests
  local node_test_exit=0
  local node_test_output=''
  local node_passed=0
  fge_cargo_test webhook-node-delivery-tests \
    -p fgit-node --lib webhook -- --nocapture || node_test_exit=$?
  if [[ -n "${FGE_TEST_STDOUT_FILE:-}" && -f "${FGE_TEST_STDOUT_FILE}" ]]; then
    node_test_output="$(<"$FGE_TEST_LOG")"
  fi
  node_passed="$(printf '%s\n' "$node_test_output" | grep -c '^test .* ok$' || true)"
  if [ "$node_test_exit" -eq 0 ] && [ "$node_passed" -ge 15 ]; then
    record_verdict "SSRF-DNS-REBIND-001" "dns_rebinding_and_retry" "http://127.0.0.1/hook" "typed_refusal_before_connect" "typed_refusal_before_connect" "pass"
  else
    record_verdict "SSRF-DNS-REBIND-001" "dns_rebinding_and_retry" "http://127.0.0.1/hook" "typed_refusal_before_connect" "failed" "fail"
  fi

  # Probe 19: Receiver-down Drill (real canonical outbox entry -> attempt 5 exhausts to DeadLetter)
  local principal_id="33333333333333333333333333333333"
  "$fg_bin" issue open "$repo_dir" "$tenant_id" "$repo_id" 1 --trusted-local \
    --principal "$principal_id" --idempotency-key "ssrf-corpus-deadletter" \
    --expected-version 0 --title "Dead-letter drill issue" \
    --body "Canonical webhook outbox payload" >/dev/null
  local outbox_json=''
  outbox_json="$("$fg_bin" webhook outbox "$repo_dir" "$tenant_id" "$repo_id" --trusted-local)"
  local outbox_delivery_id=''
  local outbox_destination=''
  outbox_delivery_id="$(printf '%s\n' "$outbox_json" | sed -n 's/.*"delivery_id":"\([^"]*\)".*/\1/p' | head -n 1)"
  outbox_destination="$(printf '%s\n' "$outbox_json" | sed -n 's/.*"destination":"\([^"]*\)".*/\1/p' | head -n 1)"
  local down_exhaust_exit=0
  local down_exhaust_out=''
  down_exhaust_out="$("$fg_bin" webhook deliver "$repo_dir" "$tenant_id" "$repo_id" --trusted-local \
    --id 1 --delivery-id "$outbox_delivery_id" --destination "$outbox_destination" \
    --at-least-once --attempt 5 --permissive-for-tests 2>&1)" || down_exhaust_exit=$?
  if [ "$down_exhaust_exit" -eq 2 ] && [[ "$down_exhaust_out" == *'"verdict":"PermanentRejection"'* ]]; then
    record_verdict "REC-DOWN-001" "receiver_down_drill" "http://127.0.0.1:19876/hook" "dead_letter" "dead_letter" "pass"
  else
    record_verdict "REC-DOWN-001" "receiver_down_drill" "http://127.0.0.1:19876/hook" "dead_letter" "non_terminal" "fail"
  fi

  # Probe 20: Dead-letter queue listing verification
  local dl_output=''
  fge_capture cli-dead-letter-list \
    "$fg_bin" webhook dead-letter list "$repo_dir" "$tenant_id" "$repo_id" --trusted-local || true
  dl_output="$(<"$FGE_LAST_STDOUT_FILE")"
  if [[ -n "$outbox_delivery_id" && "$dl_output" == *"$outbox_delivery_id"* ]]; then
    record_verdict "DEAD-LETTER-001" "dead_letter_persistence" "http://127.0.0.1:19876/hook" "recorded" "recorded" "pass"
  else
    record_verdict "DEAD-LETTER-001" "dead_letter_persistence" "http://127.0.0.1:19876/hook" "recorded" "missing" "fail"
  fi

  # Probe 21: Canonical commit remains intact and readable after receiver-down dead-lettering
  local issues_after_exit=0
  local issues_after_out=''
  issues_after_out="$("$fg_bin" issue list "$repo_dir" "$tenant_id" "$repo_id" --trusted-local 2>&1)" || issues_after_exit=$?
  if [ "$issues_after_exit" -eq 0 ] && [[ "$issues_after_out" == *'Dead-letter drill issue'* ]]; then
    record_verdict "REC-DOWN-COMMIT-001" "canonical_commit_unaffected" "http://127.0.0.1:19876/hook" "commit_intact" "commit_intact" "pass"
  else
    record_verdict "REC-DOWN-COMMIT-001" "canonical_commit_unaffected" "http://127.0.0.1:19876/hook" "commit_intact" "missing" "fail"
  fi

  # Probe 22: Live dual-secret rotation window against a real loopback HTTP receiver
  # Verifies: (a) unrotated twin sends no -Previous header, (b) before rotation signs with old secret only,
  # (c) inside --window-secs sends X-FrankenGit-Signature-256 (new secret) AND
  #     X-FrankenGit-Signature-256-Previous (old secret) over exact payload bytes,
  # (d) after expiry drops X-FrankenGit-Signature-256-Previous and signs only with new secret.
  local rot_live_exit=0
  local rot_live_out=''
  local rot_repo="$artifact_dir/rot_live_repo"
  rot_live_out="$(python3 -IB - "$fg_bin" "$rot_repo" "$tenant_id" "$repo_id" "$principal_id" <<'PY' 2>&1
import hashlib, hmac, json, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

fg_bin, repo, tenant, repo_id, principal = sys.argv[1:6]
sec_a_hex = "a1" * 32
sec_b_hex = "b2" * 32
sec_a = bytes.fromhex(sec_a_hex)
sec_b = bytes.fromhex(sec_b_hex)

received = []

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        received.append({
            "path": self.path,
            "body": body,
            "sig": self.headers.get("X-FrankenGit-Signature-256"),
            "prev": self.headers.get("X-FrankenGit-Signature-256-Previous"),
        })
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, fmt, *args):
        pass

server = HTTPServer(("127.0.0.1", 0), Handler)
port = server.server_address[1]
t = threading.Thread(target=server.serve_forever, daemon=True)
t.start()

def run(args):
    p = subprocess.run([fg_bin, *args], capture_output=True, text=True, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"cmd failed ({p.returncode}): {args}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p.stdout

def verify_hdr(header, secret, body):
    if not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(header, expected)

def open_issue_and_latest_outbox(num):
    run([
        "issue", "open", repo, tenant, repo_id, str(num), "--trusted-local",
        "--principal", principal, "--idempotency-key", f"rot-live-issue-{num}",
        "--expected-version", "0", "--title", f"Rotation issue {num}", "--body", f"Payload {num}",
    ])
    outbox = run(["webhook", "outbox", repo, tenant, repo_id, "--trusted-local"])
    entries = []
    for ln in outbox.splitlines():
        ln = ln.strip()
        if not ln.startswith("{"):
            continue
        doc = json.loads(ln)
        if isinstance(doc.get("entries"), list):
            entries.extend(doc["entries"])
        elif "delivery_id" in doc:
            entries.append(doc)
    if not entries:
        raise RuntimeError(f"no outbox entries after issue {num}: {outbox}")
    last = entries[-1]
    return last["delivery_id"], last["destination"]

try:
    url = f"http://127.0.0.1:{port}/rotation-live"
    run(["init", repo, tenant, repo_id, "sha1"])
    # Unrotated twin (hook 10) + rotated hook (hook 11)
    run(["webhook", "register", repo, tenant, repo_id, "--trusted-local", "--id", "10", "--url", url, "--secret", sec_a_hex, "--permissive-for-tests"])
    run(["webhook", "register", repo, tenant, repo_id, "--trusted-local", "--id", "11", "--url", url, "--secret", sec_a_hex, "--permissive-for-tests"])

    # 1. Unrotated twin delivery (hook 10)
    did1, dst1 = open_issue_and_latest_outbox(1)
    run(["webhook", "deliver", repo, tenant, repo_id, "--trusted-local", "--id", "10", "--delivery-id", did1, "--destination", dst1, "--at-least-once", "--attempt", "1", "--permissive-for-tests"])
    r0 = received[-1]
    assert verify_hdr(r0["sig"], sec_a, r0["body"]), f"unrotated twin sig invalid: {r0}"
    assert not verify_hdr(r0["sig"], sec_b, r0["body"]), "unrotated twin unexpectedly matched sec_b"
    assert r0["prev"] is None, f"unrotated twin sent unexpected previous header: {r0['prev']}"

    # 2. Pre-rotation delivery (hook 11)
    did2, dst2 = open_issue_and_latest_outbox(2)
    run(["webhook", "deliver", repo, tenant, repo_id, "--trusted-local", "--id", "11", "--delivery-id", did2, "--destination", dst2, "--at-least-once", "--attempt", "1", "--permissive-for-tests"])
    r1 = received[-1]
    assert verify_hdr(r1["sig"], sec_a, r1["body"]), f"before-rotation sig invalid: {r1}"
    assert r1["prev"] is None, f"before-rotation sent unexpected previous header: {r1['prev']}"

    # 3. Rotate hook 11 with short 3-second grace window and deliver inside window
    window_secs = 3
    rot_start = time.time()
    run(["webhook", "rotate", repo, tenant, repo_id, "--trusted-local", "--id", "11", "--new-secret", sec_b_hex, "--window-secs", str(window_secs)])
    did3, dst3 = open_issue_and_latest_outbox(3)
    run(["webhook", "deliver", repo, tenant, repo_id, "--trusted-local", "--id", "11", "--delivery-id", did3, "--destination", dst3, "--at-least-once", "--attempt", "1", "--permissive-for-tests"])
    r2 = received[-1]
    assert verify_hdr(r2["sig"], sec_b, r2["body"]), f"in-window primary sig did not verify new secret: {r2}"
    assert not verify_hdr(r2["sig"], sec_a, r2["body"]), "in-window primary sig unexpectedly matched old secret"
    assert r2["prev"] is not None, "in-window delivery missing X-FrankenGit-Signature-256-Previous"
    assert verify_hdr(r2["prev"], sec_a, r2["body"]), f"in-window previous sig did not verify old secret: {r2}"
    assert not verify_hdr(r2["prev"], sec_b, r2["body"]), "in-window previous sig unexpectedly matched new secret"

    # 4. Wait past window expiry and deliver again -> previous header must disappear
    remaining = (rot_start + window_secs + 1.5) - time.time()
    if remaining > 0:
        time.sleep(remaining)
    did4, dst4 = open_issue_and_latest_outbox(4)
    run(["webhook", "deliver", repo, tenant, repo_id, "--trusted-local", "--id", "11", "--delivery-id", did4, "--destination", dst4, "--at-least-once", "--attempt", "1", "--permissive-for-tests"])
    r3 = received[-1]
    assert verify_hdr(r3["sig"], sec_b, r3["body"]), f"post-window primary sig did not verify new secret: {r3}"
    assert not verify_hdr(r3["sig"], sec_a, r3["body"]), "post-window primary sig unexpectedly matched old secret"
    assert r3["prev"] is None, f"post-window delivery still sent previous header: {r3['prev']}"

    print(json.dumps({"status": "pass", "deliveries": len(received)}))
finally:
    server.shutdown()
PY
  )" || rot_live_exit=$?
  if [ "$rot_live_exit" -eq 0 ] && [[ "$rot_live_out" == *'"status": "pass"'* ]]; then
    record_verdict "SEC-ROT-LIVE-001" "live_rotation_window_headers" "http://127.0.0.1/rotation-live" "before_during_after_and_twin_verified" "before_during_after_and_twin_verified" "pass"
  else
    record_verdict "SEC-ROT-LIVE-001" "live_rotation_window_headers" "http://127.0.0.1/rotation-live" "before_during_after_and_twin_verified" "failed" "fail"
  fi

  fge_artifact "$verdict_ndjson" webhook-ssrf-verdicts

  fge_phase assert

  # Rust integration test assertions
  fge_assert_exit FG-046B-E2E-001 0 "$test_exit" \
    'webhook SSRF rust integration tests target completes successfully'
  fge_assert_cmd FG-046B-E2E-001B \
    'fgit-forge webhook_ssrf_corpus executed at least 8 real Rust tests' \
    test "$forge_passed" -ge 8
  fge_assert_contains FG-046B-E2E-002 "$test_output" \
    'ssrf_corpus_blocks_all_metadata_targets ... ok' \
    'corpus blocks all cloud metadata IP variants (dotted, decimal, hex, octal)'
  fge_assert_contains FG-046B-E2E-003 "$test_output" \
    'ssrf_corpus_blocks_all_private_and_loopback_ipv4 ... ok' \
    'corpus blocks RFC 1918, loopback, CGNAT, and broadcast/multicast IPv4 targets'
  fge_assert_contains FG-046B-E2E-004 "$test_output" \
    'ssrf_corpus_blocks_all_forbidden_ipv6_addresses ... ok' \
    'corpus blocks IPv6 loopback, ULA, link-local, IPv4-mapped, NAT64, 6to4, and discard prefixes'
  fge_assert_contains FG-046B-E2E-005 "$test_output" \
    'ssrf_corpus_blocks_embedded_credentials_and_unsupported_schemes ... ok' \
    'corpus blocks userinfo in URL authority and non-HTTP schemes'
  fge_assert_contains FG-046B-E2E-006 "$test_output" \
    'ssrf_corpus_accepts_valid_public_targets ... ok' \
    'corpus accepts valid public HTTPS endpoints'
  fge_assert_contains FG-046B-E2E-007 "$test_output" \
    'ssrf_corpus_redirect_validation ... ok' \
    'corpus blocks redirects targeting internal or metadata IPs'
  fge_assert_contains FG-046B-E2E-008 "$test_output" \
    'dual_secret_rotation_window_full_lifecycle ... ok' \
    'both secrets validate during rotation window, then prior secret strictly expires'
  fge_assert_contains FG-046B-E2E-009 "$test_output" \
    'retry_schedule_exponential_backoff_bounds_and_jitter ... ok' \
    'exponential retry schedule enforces bounds and jitter'

  fge_assert_exit FG-046B-E2E-024 0 "$public_exit" \
    "CLI accepts valid public HTTPS target https://api.github.com/webhook (out=${public_out})"
  fge_assert_contains FG-046B-E2E-024A "$public_out" '"type":"webhook_registered"' \
    'CLI emits structured webhook_registered JSON for accepted public HTTPS target'
  fge_assert_exit FG-046B-E2E-024B 0 "$drill_reg_exit" \
    "CLI registers permissive loopback webhook target for rotation and receiver-down drills (out=${drill_reg_out})"
  fge_assert_contains FG-046B-E2E-024C "$drill_reg_out" '"type":"webhook_registered"' \
    'CLI emits structured webhook_registered JSON for permissive drill target'

  # Rotation window, Retry non-fabrication, DNS rebinding, Receiver-down assertions
  fge_assert_exit FG-046B-E2E-025 0 "$rotate_exit" \
    "CLI successfully initiates dual-secret rotation window (out=${rotate_out})"
  fge_assert_contains FG-046B-E2E-025B "$rotate_out" '"type":"webhook_secret_rotated"' \
    'CLI emits structured webhook_secret_rotated JSON receipt'
  fge_assert_contains FG-046B-E2E-025C "$rotate_out" '"window_secs":3600' \
    'CLI rotation receipt records exact 3600s dual-secret grace window'
  fge_assert_exit FG-046B-E2E-025D 0 "$rot_live_exit" \
    "live HTTP receiver verifies dual-secret rotation window headers before, during, and after expiry plus unrotated twin (out=${rot_live_out})"
  fge_assert_exit FG-046B-E2E-026 0 "$node_test_exit" \
    'fgit-node webhook delivery, SSRF, and DNS-rebinding unit tests pass'
  fge_assert_cmd FG-046B-E2E-026B \
    'fgit-node webhook unit suite executed at least 15 real Rust tests' \
    test "$node_passed" -ge 15
  fge_assert_contains FG-046B-E2E-027 "$node_test_output" \
    'webhook::tests::webhook_successful_retry_does_not_fabricate_duplicate_suppression ... ok' \
    'successful retry truthfully reports Accepted without fabricating duplicate suppression'
  fge_assert_contains FG-046B-E2E-027B "$node_test_output" \
    'webhook::retry_tests::dns_rebinding_across_retry_attempts_refuses_typed_before_connect_with_permitted_twin ... ok' \
    'DNS rebinding across retry attempts refuses typed before connect with permitted twin'
  fge_assert_contains FG-046B-E2E-027C "$node_test_output" \
    'webhook::retry_tests::unsafe_or_overbound_dns_answers_refuse_before_connect_on_every_attempt ... ok' \
    'unsafe or overbound DNS answers refuse before connect on every attempt'
  fge_assert_contains FG-046B-E2E-027D "$node_test_output" \
    'webhook::tests::webhook_ssrf_blocked_target_immediately_rejects_and_dead_letters ... ok' \
    'SSRF-blocked target immediately rejects and dead-letters without connecting'
  fge_assert_contains FG-046B-E2E-027E "$node_test_output" \
    'webhook::tests::dual_secret_rotation_window_emits_previous_signature_only_inside_window ... ok' \
    'webhook delivery emits X-FrankenGit-Signature-256-Previous only inside active rotation window'
  fge_assert_exit FG-046B-E2E-028 2 "$down_exhaust_exit" \
    'receiver down attempt 5 exhausts retries to terminal failure (exit 2)'
  fge_assert_contains FG-046B-E2E-028B "$down_exhaust_out" \
    '"verdict":"PermanentRejection"' \
    'receiver down attempt 5 emits typed PermanentRejection JSON verdict'
  fge_assert_cmd FG-046B-E2E-029A \
    'canonical webhook outbox emits a non-empty delivery_id' \
    test -n "$outbox_delivery_id"
  fge_assert_contains FG-046B-E2E-029 "$dl_output" \
    "$outbox_delivery_id" \
    'exhausted canonical outbox delivery is permanently recorded in dead-letter queue'
  fge_assert_exit FG-046B-E2E-029B 0 "$issues_after_exit" \
    'canonical issue read succeeds after receiver-down dead-letter exhaustion'
  fge_assert_contains FG-046B-E2E-029C "$issues_after_out" \
    'Dead-letter drill issue' \
    'canonical commit remains intact and readable after webhook receiver failure'

  # Verdict bundle artifact assertions
  fge_assert_file FG-046B-E2E-030 "$verdict_ndjson" \
    'per-probe NDJSON verdicts artifact file is created'
  fge_assert_cmd FG-046B-E2E-031 \
    'verdict bundle contains at least 23 tested probes' \
    test "$(wc -l <"$verdict_ndjson")" -ge 23
  fge_assert_cmd FG-046B-E2E-032 \
    'verdict bundle contains zero fail verdicts' \
    test "$(grep -c '"verdict":"fail"' "$verdict_ndjson" || true)" -eq 0
}

fge_init webhook_ssrf_corpus
fge_context helper_runtime python3
fge_cargo_target python3 -IB "$FGE_REPO_ROOT/scripts/e2e/helpers/cargo_test.py"
fge_kind cargo-test-wrapper
fge_context bead frankengit-fg046b-webhook-ssrf-rdro
fge_context suite webhook-ssrf-corpus
fge_context evidence_class local_exact
fge_context non_claim 'Adversarial validation runs within sandboxed pure-Rust engine; does not claim live WAN public internet connectivity.'
main
