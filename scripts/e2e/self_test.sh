#!/usr/bin/env bash
# =============================================================================
# FrankenGit e2e harness self-test  --  scripts/e2e/self_test.sh
# Owner bead: frankengit-fg000a-e2e-harness-4ci
#
# Drives scripts/e2e/run_all.sh over the fixtures in selftests/fixtures/ and
# asserts the EXACT disposition each one must produce. Every planted negative
# is paired with a near-identical permitted case that proceeds, so a green run
# proves the harness both catches the defect and does not cry wolf.
#
# usage: scripts/e2e/self_test.sh
#
# SCOPE CLAIM, stated plainly: this proves the harness's own mechanics and
# nothing else. It is not subsystem evidence, it is not release coverage, and
# no number of self-test assertions says anything about a FrankenGit
# capability. `full` and `release` stay dormant until FG-091 lands the exact
# expected-suite manifest.
#
# This driver is deliberately NOT under suites/, because it invokes run_all.sh
# recursively and its fixtures are designed to fail.
# =============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$HERE/lib.sh"

fge_init harness-self-test

RUN_ALL="$HERE/run_all.sh"
FIXTURES="$HERE/selftests/fixtures"
CASES="$(fge_tempdir cases)"

# Set by run_case:
CASE_RC=0
CASE_DISPOSITION=''
CASE_DETAIL=''
CASE_SUITE_STATUS=''
CASE_RECEIPT=''
CASE_OUT=''
declare -a CASE_FAILED_IDS=()
declare -a CASE_CROSS_DUP=()

# run_path_case NAME TIMEOUT ATTEMPTS SCRIPT...
#
# run_all's own stderr is captured to an artifact rather than discarded: it is
# the subject under test here, and the file is registered as evidence below.
run_path_case() {
  local name=$1 secs=$2 attempts=$3
  shift 3
  CASE_OUT="$CASES/$name"
  mkdir -p "$CASE_OUT"

  CASE_RC=0
  "$RUN_ALL" --out "$CASE_OUT/run" --timeout "$secs" --attempts "$attempts" \
    "$@" >"$CASE_OUT/stdout.log" 2>"$CASE_OUT/stderr.log" || CASE_RC=$?

  CASE_RECEIPT="$CASE_OUT/run/receipt.ndjson"
  CASE_DISPOSITION=''
  CASE_DETAIL=''
  CASE_SUITE_STATUS=''
  CASE_FAILED_IDS=()
  CASE_CROSS_DUP=()

  local line
  line=$(grep -m1 '"kind":"suite_script"' "$CASE_RECEIPT" 2>/dev/null || printf '')
  if [ -n "$line" ] && fge_json_top "$line"; then
    CASE_DISPOSITION=$(fge_json_unquote "${FGE_JSON[disposition]-\"\"}")
    CASE_DETAIL=$(fge_json_unquote "${FGE_JSON[detail]-\"\"}")
    if fge_json_array_strings "${FGE_JSON[failed_ids]-[]}"; then
      CASE_FAILED_IDS=("${FGE_JSON_ARRAY[@]+"${FGE_JSON_ARRAY[@]}"}")
    fi
  fi

  line=$(grep -m1 '"kind":"suite_terminal"' "$CASE_RECEIPT" 2>/dev/null || printf '')
  if [ -n "$line" ] && fge_json_top "$line"; then
    CASE_SUITE_STATUS=$(fge_json_unquote "${FGE_JSON[status]-\"\"}")
    if fge_json_array_strings "${FGE_JSON[cross_script_duplicate_ids]-[]}"; then
      CASE_CROSS_DUP=("${FGE_JSON_ARRAY[@]+"${FGE_JSON_ARRAY[@]}"}")
    fi
  fi
  return 0
}

# run_case NAME TIMEOUT ATTEMPTS FIXTURE...
run_case() {
  local name=$1 secs=$2 attempts=$3
  shift 3
  local -a fixtures=()
  local f
  for f in "$@"; do fixtures+=("$FIXTURES/$f"); done
  run_path_case "$name" "$secs" "$attempts" "${fixtures[@]}"
}

# expect_case ID_PREFIX NAME EXPECTED_RC EXPECTED_DISPOSITION FIXTURE [TIMEOUT]
expect_case() {
  local idp=$1 name=$2 want_rc=$3 want_disp=$4 fixture=$5 secs=${6:-60}
  run_case "$name" "$secs" 1 "$fixture"
  fge_assert_eq "${idp}-RC" "$want_rc" "$CASE_RC" \
    "run_all exit status for $name"
  fge_assert_eq "${idp}-DISP" "$want_disp" "$CASE_DISPOSITION" \
    "disposition for $name"
}

# ---------------------------------------------------------------------------
# The fixture's OWN terminal record, read straight from its NDJSON log.
#
# run_all re-derives most non-pass conditions independently of lib.sh, which is
# deliberate defence in depth -- but it means a self-test that only inspects
# run_all's verdict cannot see lib.sh's verdict go wrong. Mutation testing
# confirmed exactly that: weakening lib.sh's skip, zero-assertion and cleanup
# rules left the suite green because run_all still caught each one. These
# assertions pin the library's own judgement so both layers are load-bearing.
# ---------------------------------------------------------------------------
FIX_STATUS=''
FIX_EXIT=''
FIX_CLEANUP=''
FIX_ZERO=''
FIX_CONTAINMENT=''
FIX_SKIPPED=''
FIX_UNSUPPORTED=''
FIX_OBLIG=''
FIX_DUPS=''
FIX_LOG=''

# fixture_terminal CASE_OUT SCRIPT_ID [ATTEMPT]
fixture_terminal() {
  local case_out=$1 script_id=$2 attempt=${3:-1}
  FIX_LOG="$case_out/run/scripts/$script_id/attempt-$attempt/e2e.ndjson"
  FIX_STATUS=''
  FIX_EXIT=''
  FIX_CLEANUP=''
  FIX_ZERO=''
  FIX_CONTAINMENT=''
  FIX_SKIPPED=''
  FIX_UNSUPPORTED=''
  FIX_OBLIG=''
  FIX_DUPS=''
  [ -f "$FIX_LOG" ] || return 1
  local line
  line=$(grep '"kind":"terminal"' "$FIX_LOG" 2>/dev/null | tail -1)
  [ -n "$line" ] || return 1
  fge_json_top "$line" || return 1
  local term=${FGE_JSON[terminal]-}
  [ -n "$term" ] || return 1
  fge_json_top "$term" || return 1
  FIX_STATUS=$(fge_json_unquote "${FGE_JSON[status]-}")
  FIX_EXIT=${FGE_JSON[exit_code]-}
  FIX_CLEANUP=$(fge_json_unquote "${FGE_JSON[cleanup_state]-}")
  FIX_ZERO=${FGE_JSON[zero_assertions]-}
  FIX_CONTAINMENT=$(fge_json_unquote "${FGE_JSON[containment]-}")
  FIX_SKIPPED=${FGE_JSON[skipped]-}
  FIX_UNSUPPORTED=${FGE_JSON[unsupported]-}
  FIX_OBLIG=${FGE_JSON[obligations_outstanding]-}
  FIX_DUPS=${FGE_JSON[duplicate_ids]-}
  return 0
}

# assert_fixture_fails ID_PREFIX SCRIPT_ID DESC
# The library itself must call the run a failure and exit nonzero.
assert_fixture_fails() {
  local idp=$1 sid=$2 desc=$3
  if ! fixture_terminal "$CASE_OUT" "$sid"; then
    fge_fail "${idp}-LIBTERM" "could not read the terminal record for $sid"
    return 0
  fi
  fge_assert_eq "${idp}-LIBSTATUS" fail "$FIX_STATUS" \
    "lib.sh itself marks $desc a failure"
  fge_assert_ne "${idp}-LIBEXIT" 0 "$FIX_EXIT" \
    "lib.sh itself exits nonzero for $desc"
  return 0
}

# ---------------------------------------------------------------------------
# permitted controls: the harness must NOT cry wolf
# ---------------------------------------------------------------------------
fge_phase action
fge_step controls 'permitted counterparts run first'
fge_phase assert

# A successful exit alone cannot tell an empty Cargo capture from a test.
# Join continuations so env-prefixed and multi-line commands are covered too.
direct_cargo_tests() {
  local file=$1 line pending='' first=0 number=0
  while IFS= read -r line || [[ -n $line ]]; do
    number=$((number + 1))
    if [[ -z $pending ]]; then first=$number; fi
    pending+=$line
    if [[ $pending == *\\ ]]; then
      pending=${pending%\\}
      continue
    fi
    if [[ ! $pending =~ ^[[:space:]]*(#|fge_context[[:space:]]) &&
          $pending =~ (^|[[:space:]\;\|\&\(])cargo[[:space:]]+test([[:space:]\;\|\&\)]|$) ]]; then
      printf '%s:%s: use fge_cargo_test\n' "$file" "$first"
    fi
    pending=''
  done <"$file"
}
printf '%s\n' '# fixture' 'fge_capture lane \' '  env SEED=7 cargo test --lib' \
  'output=$FGE_LAST_STDOUT' >"$CASES/direct-cargo"
printf '%s\n' 'fge_cargo_test lane -p pkg --lib' 'output=$(<"$FGE_TEST_LOG")' >"$CASES/host-cargo"
fge_assert_eq FG-000A-ST-CARGO-PLANTED "$CASES/direct-cargo:2: use fge_cargo_test" \
  "$(direct_cargo_tests "$CASES/direct-cargo")" 'identify the original command and line in an unsafe capture'
fge_assert_eq FG-000A-ST-CARGO-TWIN '' "$(direct_cargo_tests "$CASES/host-cargo")" \
  'the suite can grade the host test log'
required_count=0
direct_calls=''
while IFS=$'\t' read -r _ _ _ suite _ classification _; do
  [[ $classification == required ]] || continue
  required_count=$((required_count + 1))
  direct_calls+="$(direct_cargo_tests "$FGE_REPO_ROOT/$suite")"
done <"$HERE/manifests/single-node.tsv"
fge_assert_cmd FG-000A-ST-CARGO-MANIFEST 'the scan included required suites' test "$required_count" -gt 0
fge_assert_eq FG-000A-ST-CARGO-HOST '' "$direct_calls" 'required suites grade Cargo tests on the host'

expect_case FG-000A-ST-CTL   control-basic       0 ok pos_control.sh
expect_case FG-000A-ST-CLNOK control-cleanup-ok  0 ok pos_cleanup_ok.sh
expect_case FG-000A-ST-OBLOK control-obligation  0 ok pos_obligation_closed.sh

# The permitted control must produce a receipt that is itself valid NDJSON.
run_case receipt-shape 60 1 pos_control.sh
fge_assert_ndjson FG-000A-ST-RECEIPT-NDJSON "$CASE_RECEIPT" \
  'the suite receipt is valid NDJSON'
fge_assert_eq FG-000A-ST-RECEIPT-STATUS pass "$CASE_SUITE_STATUS" \
  'a clean suite reports status pass'

# Reusing the same output path must leave the first receipt intact. A
# script that exits without writing a log could otherwise inherit a pass.
original=$(fge_digest_file "$CASE_RECEIPT")
reuse_rc=0
"$RUN_ALL" --out "$CASE_OUT/run" "$FIXTURES/pos_control.sh" \
  >"$CASE_OUT/reuse.stdout" 2>"$CASE_OUT/reuse.stderr" || reuse_rc=$?
fge_assert_eq FG-000A-ST-REUSE-RC 2 "$reuse_rc" 'reuse of a receipt directory is refused'
fge_assert_eq FG-000A-ST-REUSE-ORIGINAL "$original" "$(fge_digest_file "$CASE_RECEIPT")" \
  'an output collision preserves the original suite receipt'

# Different script paths can flatten to one ID, and hence one log path.
collision_root="$CASES/collision"
mkdir -p "$collision_root/a"
cp "$FIXTURES/pos_control.sh" "$collision_root/a/b.sh"
cp "$FIXTURES/pos_control.sh" "$collision_root/a-b.sh"
collision_rc=0
"$RUN_ALL" --dir "$collision_root" --list >"$CASES/collision.stdout" \
  2>"$CASES/collision.stderr" || collision_rc=$?
fge_assert_eq FG-000A-ST-OUTPUT-COLLISION 2 "$collision_rc" \
  'discovery rejects two scripts sharing one output ID before launch'

# A sandbox that resets the declared build identity invalidates the result.
env_case="$CASES/env-case.sh"
cat >"$env_case" <<'ENV_CASE'
#!/usr/bin/env bash
unset "$DROP_FIELD"
exec "$CONTROL_SCRIPT"
ENV_CASE
chmod +x "$env_case"
FGE_TARGET=diagnostic FGE_PROFILE=probe FGE_REVISION_DIRTY=true FGE_FEATURES=probe \
  run_case env-kept 30 1 pos_control.sh
fge_assert_eq FG-000A-ST-ENV-KEPT ok "$CASE_DISPOSITION" 'a matching build identity is accepted'
for field in TARGET PROFILE REVISION_DIRTY FEATURES; do
  FGE_TARGET=diagnostic FGE_PROFILE=probe FGE_REVISION_DIRTY=true FGE_FEATURES=probe \
    DROP_FIELD="FGE_$field" CONTROL_SCRIPT="$FIXTURES/pos_control.sh" \
    run_path_case "env-$field" 30 1 "$env_case"
  fge_assert_eq "FG-000A-ST-ENV-$field" malformed_log "$CASE_DISPOSITION" \
    "the runner detects lost FGE_$field"
done

# fge__esc's backslash doubling must come before every later substitution that
# introduces a backslash. A reordering can still yield valid JSON but decode to
# the wrong bytes, so test both JSON validity and the byte-exact round trip.
# Every pair of the five affected byte classes appears in both input orders.
assert_esc_pair_round_trip() {
  local id=$1 first_name=$2 first=$3 second_name=$4 second=$5
  local original escaped decoded json_valid=false
  original="pair:${first}|${second}:end"
  fge__esc "$original"
  escaped=$FGE__E
  if fge_json_validate_line "{\"value\":\"$escaped\"}"; then
    json_valid=true
  fi
  fge_assert_eq "${id}-JSON" true "$json_valid" \
    "fge__esc emits valid JSON for ${first_name} before ${second_name}"
  if decoded=$(fge_json_unquote "\"$escaped\""); then
    fge_assert_eq "${id}-ROUNDTRIP" "$original" "$decoded" \
      "fge__esc preserves ${first_name} before ${second_name} exactly"
  else
    fge_fail "${id}-ROUNDTRIP" \
      "fge_json_unquote rejected fge__esc output for ${first_name} before ${second_name}"
  fi
}

declare -a ESC_PAIR_NAMES=(backslash quote newline tab control)
declare -a ESC_PAIR_BYTES=($'\\' '"' $'\n' $'\t' $'\001')
for esc_first in "${!ESC_PAIR_NAMES[@]}"; do
  for esc_second in "${!ESC_PAIR_NAMES[@]}"; do
    [ "$esc_first" -eq "$esc_second" ] && continue
    assert_esc_pair_round_trip \
      "FG-000A-ST-ESC-${ESC_PAIR_NAMES[$esc_first]^^}-${ESC_PAIR_NAMES[$esc_second]^^}" \
      "${ESC_PAIR_NAMES[$esc_first]}" "${ESC_PAIR_BYTES[$esc_first]}" \
      "${ESC_PAIR_NAMES[$esc_second]}" "${ESC_PAIR_BYTES[$esc_second]}"
  done
done

# ---------------------------------------------------------------------------
# planted negatives, one disposition each
# ---------------------------------------------------------------------------
expect_case FG-000A-ST-CMDFAIL  command-failure    1 failed           neg_command_failure.sh
assert_fixture_fails FG-000A-ST-CMDFAIL selftests-fixtures-neg_command_failure 'a failed command'

expect_case FG-000A-ST-MISMATCH assert-mismatch    1 failed           neg_assert_mismatch.sh
assert_fixture_fails FG-000A-ST-MISMATCH selftests-fixtures-neg_assert_mismatch 'a mismatched assertion'

# fge_tempdir must refuse a NAME that escapes the artifact work directory
# (frankengit-e4gj). The fixture takes a PERMITTED name first, so a guard that
# rejected everything would die there with a different message instead of
# looking like a correct refusal.
expect_case FG-000A-ST-TMPDIR   tempdir-traversal  1 failed           neg_tempdir_traversal.sh
assert_fixture_fails FG-000A-ST-TMPDIR selftests-fixtures-neg_tempdir_traversal 'a traversal tempdir NAME'

expect_case FG-000A-ST-ZERO     zero-assertions    1 zero_assertions  neg_zero_assertions.sh
assert_fixture_fails FG-000A-ST-ZERO selftests-fixtures-neg_zero_assertions 'a run that proved nothing'
fge_assert_eq FG-000A-ST-ZERO-LIBFLAG true "$FIX_ZERO" \
  'lib.sh raises zero_assertions in its own terminal record'

expect_case FG-000A-ST-DUP      duplicate-id       1 duplicate_ids    neg_duplicate_id.sh
assert_fixture_fails FG-000A-ST-DUP selftests-fixtures-neg_duplicate_id 'a duplicated acceptance id'
fge_assert_eq FG-000A-ST-DUP-LIBIDS '["FG-000A-DUP-001"]' "$FIX_DUPS" \
  'lib.sh names the duplicated id in its own terminal record'

expect_case FG-000A-ST-CLEANUP  cleanup-failure    1 cleanup_failed   neg_cleanup_failure.sh
assert_fixture_fails FG-000A-ST-CLEANUP selftests-fixtures-neg_cleanup_failure 'a failing cleanup'
fge_assert_eq FG-000A-ST-CLEANUP-LIBSTATE failed "$FIX_CLEANUP" \
  'lib.sh records cleanup_state=failed'

expect_case FG-000A-ST-SKIP     skipped-assertion  1 skipped          neg_skip.sh
assert_fixture_fails FG-000A-ST-SKIP selftests-fixtures-neg_skip 'a skipped assertion'
fge_assert_eq FG-000A-ST-SKIP-LIBCOUNT 1 "$FIX_SKIPPED" \
  'lib.sh counts the skipped assertion'

expect_case FG-000A-ST-UNSUP    unsupported-result 1 unsupported      neg_unsupported.sh
assert_fixture_fails FG-000A-ST-UNSUP selftests-fixtures-neg_unsupported 'an unsupported result'
fge_assert_eq FG-000A-ST-UNSUP-LIBCOUNT 1 "$FIX_UNSUPPORTED" \
  'lib.sh counts the unsupported assertion'

expect_case FG-000A-ST-OBLIG    obligation-leak    1 containment      neg_obligation_leak.sh
assert_fixture_fails FG-000A-ST-OBLIG selftests-fixtures-neg_obligation_leak 'a leaked obligation'
fge_assert_eq FG-000A-ST-OBLIG-LIBCONT failed "$FIX_CONTAINMENT" \
  'lib.sh reports containment failure for an unresolved obligation'
fge_assert_eq FG-000A-ST-OBLIG-LIBCOUNT 1 "$FIX_OBLIG" \
  'lib.sh counts the outstanding obligation'

expect_case FG-000A-ST-ORPHAN   orphan-child       1 containment      neg_orphan_child.sh
assert_fixture_fails FG-000A-ST-ORPHAN selftests-fixtures-neg_orphan_child 'an orphaned child'
fge_assert_eq FG-000A-ST-ORPHAN-LIBCONT failed "$FIX_CONTAINMENT" \
  'lib.sh reports containment failure for a child that ignored SIGTERM'

expect_case FG-000A-ST-NO-BUDGET control-no-budget 0 ok pos_control.sh 0
if command -v setsid >/dev/null 2>&1; then
  for secs in 0 30; do
    expect_case "FG-000A-ST-GROUP-$secs" "group-$secs" 1 containment neg_undrained_group.sh "$secs"
    fge_assert_cmd "FG-000A-ST-GROUP-DRAIN-$secs" 'the runner stopped the inherited output writer' \
      test ! -e "$CASE_OUT/run/scripts/selftests-fixtures-neg_undrained_group/attempt-1/undrained"
  done
fi

expect_case FG-000A-ST-COLLIDE  artifact-collision 1 failed           neg_artifact_collision.sh
assert_fixture_fails FG-000A-ST-COLLIDE selftests-fixtures-neg_artifact_collision 'an artifact name collision'

# The permitted control's own terminal record is the counterpart of every
# assert_fixture_fails above: clean on exactly the fields they see dirty.
run_case control-terminal 60 1 pos_control.sh
if fixture_terminal "$CASE_OUT" selftests-fixtures-pos_control; then
  fge_assert_eq FG-000A-ST-CTL-LIBSTATUS pass "$FIX_STATUS" 'the control run is a pass'
  fge_assert_eq FG-000A-ST-CTL-LIBEXIT   0    "$FIX_EXIT"   'the control run exits 0'
  fge_assert_eq FG-000A-ST-CTL-LIBZERO   false "$FIX_ZERO"  'the control run proved something'
  fge_assert_eq FG-000A-ST-CTL-LIBCONT   ok   "$FIX_CONTAINMENT" 'the control run contains its children'
  fge_assert_eq FG-000A-ST-CTL-LIBDUPS   '[]' "$FIX_DUPS"   'the control run has no duplicate ids'
  fge_assert_eq FG-000A-ST-CTL-LIBSKIP   0    "$FIX_SKIPPED" 'the control run skips nothing'
else
  fge_fail FG-000A-ST-CTL-LIBTERM 'could not read the control terminal record'
fi

# Log-shape negatives.
expect_case FG-000A-ST-MALFORM  malformed-ndjson   1 malformed_log    corrupt_malformed.sh
expect_case FG-000A-ST-TRUNCSEQ truncated-record   1 truncated_log    corrupt_truncated_seq.sh
expect_case FG-000A-ST-NONEWL   truncated-stream   1 truncated_log    corrupt_no_newline.sh
expect_case FG-000A-ST-NOTERM   missing-terminal   1 missing_terminal corrupt_missing_terminal.sh
expect_case FG-000A-ST-EXITMM   exit-mismatch      1 exit_mismatch    corrupt_exit_mismatch.sh
expect_case FG-000A-ST-NOLOG    missing-log        1 missing_log      corrupt_missing_log.sh
expect_case FG-000A-ST-NOKEY    missing-base-key   1 malformed_log    corrupt_missing_key.sh
fge_assert_contains FG-000A-ST-NOKEY-DETAIL "$CASE_DETAIL" "missing required key 'replay'" \
  'a record that parses but lost a required base key is named precisely'

# Timeout: a 3s budget against a 30s stall.
expect_case FG-000A-ST-TIMEOUT  wall-timeout       1 timeout          neg_timeout.sh 3

# ---------------------------------------------------------------------------
# the two truncation negatives must be distinguishable, not merely both "bad"
# ---------------------------------------------------------------------------
run_case detail-noneline 60 1 corrupt_no_newline.sh
fge_assert_contains FG-000A-ST-NONEWL-DETAIL "$CASE_DETAIL" 'does not end with a newline' \
  'a cut-off stream is reported as such'
run_case detail-truncseq 60 1 corrupt_truncated_seq.sh
fge_assert_contains FG-000A-ST-TRUNCSEQ-DETAIL "$CASE_DETAIL" 'highest seq is' \
  'a lost record is reported as a sequence gap, not a generic parse error'

# ---------------------------------------------------------------------------
# every assertion helper's failing branch fires exactly once
# ---------------------------------------------------------------------------
run_case assert-negatives 60 1 neg_assert_negatives.sh
expected_failed='FG-000A-NEG-EQ FG-000A-NEG-NE FG-000A-NEG-EXIT FG-000A-NEG-CONT FG-000A-NEG-NCONT FG-000A-NEG-NCONTE FG-000A-NEG-MATCH FG-000A-NEG-MATCHE FG-000A-NEG-FILE FG-000A-NEG-NFILE FG-000A-NEG-NFILEE FG-000A-NEG-DIR FG-000A-NEG-DIG FG-000A-NEG-DIGM FG-000A-NEG-NDJ FG-000A-NEG-NDJM FG-000A-NEG-NDJE FG-000A-NEG-CMD FG-000A-NEG-CMDE FG-000A-NEG-EXITE FG-000A-NEG-FAIL'
fge_assert_eq FG-000A-ST-NEGSET "$expected_failed" "${CASE_FAILED_IDS[*]}" \
  'the failing branch of every assertion helper fires exactly once, in order'
fge_assert_eq FG-000A-ST-NEGCOUNT 21 "${#CASE_FAILED_IDS[@]}" \
  'twenty-one assertion negatives are accounted for'

# ---------------------------------------------------------------------------
# a retry that passes never launders the first attempt
# ---------------------------------------------------------------------------
expect_case FG-000A-ST-INNER-RETRY flaky-internal 1 flaky flaky_within_script.sh
run_case flaky-retry 60 2 flaky_by_attempt.sh
fge_assert_eq FG-000A-ST-FLAKY-RC 1 "$CASE_RC" \
  'a suite whose first attempt failed is non-pass even though a retry passed'
fge_assert_eq FG-000A-ST-FLAKY-DISP flaky "$CASE_DISPOSITION" \
  'the flaky disposition is recorded rather than a green'
fge_assert_file FG-000A-ST-FLAKY-PRESERVED \
  "$CASE_OUT/run/scripts/selftests-fixtures-flaky_by_attempt/attempt-1/e2e.ndjson" \
  'the first attempt log is preserved alongside the retry'
fge_assert_file FG-000A-ST-FLAKY-ATTEMPT2 \
  "$CASE_OUT/run/scripts/selftests-fixtures-flaky_by_attempt/attempt-2/e2e.ndjson" \
  'the second attempt log is kept too'

# The same fixture with a single attempt is a plain failure, not "flaky".
run_case flaky-single 60 1 flaky_by_attempt.sh
fge_assert_eq FG-000A-ST-FLAKY-SINGLE failed "$CASE_DISPOSITION" \
  'without retries the same fixture is simply a failure'

# ---------------------------------------------------------------------------
# one acceptance ID has exactly one owning script
# ---------------------------------------------------------------------------
run_case cross-duplicate 60 1 pos_control.sh neg_cross_dup.sh
fge_assert_eq FG-000A-ST-CROSSDUP-RC 1 "$CASE_RC" \
  'two scripts claiming one acceptance ID fail the suite'
fge_assert_eq FG-000A-ST-CROSSDUP-ID 'FG-000A-CTL-001' "${CASE_CROSS_DUP[*]}" \
  'the contested acceptance ID is named exactly'

# ---------------------------------------------------------------------------
# discovery, and the refusal to pass vacuously
# ---------------------------------------------------------------------------
fge_phase action
empty_dir="$(fge_tempdir empty-suite)"
suite_dir="$(fge_tempdir discovery-suite)"
mkdir -p "$suite_dir/area"
cp "$FIXTURES/pos_control.sh" "$suite_dir/area/discovered_one.sh"
chmod +x "$suite_dir/area/discovered_one.sh"
printf 'not a script\n' >"$suite_dir/area/notes.txt"

empty_rc=0
FGE_LIB="$HERE/lib.sh" "$RUN_ALL" --dir "$empty_dir" --out "$CASES/empty/run" \
  >"$CASES/empty.stdout" 2>"$CASES/empty.stderr" || empty_rc=$?

list_out=$(FGE_LIB="$HERE/lib.sh" "$RUN_ALL" --dir "$suite_dir" --list 2>/dev/null || printf '')

disc_rc=0
FGE_LIB="$HERE/lib.sh" "$RUN_ALL" --dir "$suite_dir" --out "$CASES/discovery/run" \
  --timeout 60 >"$CASES/discovery.stdout" 2>"$CASES/discovery.stderr" || disc_rc=$?

fge_phase assert
fge_assert_eq FG-000A-ST-EMPTY-RC 1 "$empty_rc" \
  'a suite that selected zero scripts fails structurally instead of passing vacuously'
fge_assert_contains FG-000A-ST-LIST "$list_out" 'discovered_one' \
  '--list reports the discovered script'
fge_assert_not_contains FG-000A-ST-LIST-NONSH "$list_out" 'notes.txt' \
  'discovery ignores non-.sh files'
fge_assert_eq FG-000A-ST-DISCOVER-RC 0 "$disc_rc" \
  'a discovered healthy script passes through the discovery path'

# ---------------------------------------------------------------------------
# explicit SCRIPT arguments stay verbatim, but a missing path must not be
# misdiagnosed as an executable-bit failure. A present, regular non-executable
# control proves the two refusal details do not collapse back together.
# ---------------------------------------------------------------------------
fge_phase action
explicit_probe_dir="$(fge_tempdir explicit-script-path)"
explicit_nonexec="$explicit_probe_dir/non_executable.sh"
cp "$FIXTURES/pos_control.sh" "$explicit_nonexec"
chmod 0644 "$explicit_nonexec"

# The target file exists under scripts/e2e/, but explicit SCRIPT arguments are
# intentionally used verbatim from the repository root. Do not add implicit
# prefixing here: this assertion pins the documented path semantics.
run_path_case explicit-relative-missing 60 1 suites/treefs/path_security.sh
explicit_missing_rc=$CASE_RC
explicit_missing_disposition=$CASE_DISPOSITION
explicit_missing_detail=$CASE_DETAIL

run_path_case explicit-bare-missing 60 1 treefs/path_security.sh
explicit_bare_missing_rc=$CASE_RC
explicit_bare_missing_detail=$CASE_DETAIL

run_path_case explicit-non-executable 60 1 "$explicit_nonexec"
explicit_nonexec_rc=$CASE_RC
explicit_nonexec_disposition=$CASE_DISPOSITION
explicit_nonexec_detail=$CASE_DETAIL

run_path_case explicit-absolute-control 60 1 "$FIXTURES/pos_control.sh"
explicit_control_rc=$CASE_RC
explicit_control_disposition=$CASE_DISPOSITION

fge_phase assert
fge_assert_eq FG-000A-ST-EXPLICIT-MISSING-RC 1 "$explicit_missing_rc" \
  'a suites-relative explicit path remains verbatim and therefore is not found from the repository root'
fge_assert_eq FG-000A-ST-EXPLICIT-MISSING-DISP not_executable "$explicit_missing_disposition" \
  'a missing explicit path remains a not-run script disposition'
fge_assert_eq FG-000A-ST-EXPLICIT-MISSING-DETAIL 'path does not exist' "$explicit_missing_detail" \
  'a missing explicit path is diagnosed as missing, not as a mode-bit failure'
fge_assert_eq FG-000A-ST-EXPLICIT-BARE-RC 1 "$explicit_bare_missing_rc" \
  'a bare explicit path also remains verbatim and is not resolved below scripts/e2e'
fge_assert_eq FG-000A-ST-EXPLICIT-BARE-DETAIL 'path does not exist' "$explicit_bare_missing_detail" \
  'a bare explicit path gets the same missing-path diagnosis'
fge_assert_eq FG-000A-ST-EXPLICIT-NONEXEC-RC 1 "$explicit_nonexec_rc" \
  'a present regular explicit path without execute permission remains non-pass'
fge_assert_eq FG-000A-ST-EXPLICIT-NONEXEC-DISP not_executable "$explicit_nonexec_disposition" \
  'a present non-executable explicit path retains the not-run disposition'
fge_assert_eq FG-000A-ST-EXPLICIT-NONEXEC-DETAIL 'path exists but is not executable' "$explicit_nonexec_detail" \
  'a present regular path without execute permission is diagnosed distinctly'
fge_assert_eq FG-000A-ST-EXPLICIT-CONTROL-RC 0 "$explicit_control_rc" \
  'an absolute executable explicit path continues to run'
fge_assert_eq FG-000A-ST-EXPLICIT-CONTROL-DISP ok "$explicit_control_disposition" \
  'the executable explicit control remains an ordinary passing script'

# ---------------------------------------------------------------------------
# a scoped profile names every outside area in its receipt without turning a
# legitimate area-scoped profile into an all-corpus gate
# ---------------------------------------------------------------------------
fge_phase action
# Keep the real script ID namespace without publishing fixtures into the
# live suite inventory. Both root markers are needed by fge__repo_root.
profile_root=$(fge_tempdir profile-coverage)
profile_e2e="$profile_root/scripts/e2e"
mkdir -p "$profile_e2e/manifests"
cp "$FGE_REPO_ROOT/AGENTS.md" "$FGE_REPO_ROOT/Cargo.toml" "$profile_root/"
cp "$HERE"/*.sh "$profile_e2e/"
profile_manifest="$profile_e2e/manifests/profile-coverage-probe.tsv"
profile_declared_dir="$profile_e2e/suites/profile_coverage_declared"
profile_declared_script="$profile_declared_dir/declared.sh"
profile_probe_dir="$profile_e2e/suites/profile_coverage_probe"
profile_probe_script="$profile_probe_dir/undeclared.sh"
profile_nested_dir="$profile_declared_dir/nested"
profile_nested_script="$profile_nested_dir/undeclared.sh"
profile_probe_ready=false
if [ -e "$profile_manifest" ] || [ -e "$profile_declared_dir" ] || [ -e "$profile_probe_dir" ] || [ -e "$profile_nested_dir" ]; then
  fge_fail FG-000A-ST-PROFILE-PRECONDITION \
    'profile-coverage probe paths already exist; refusing to overwrite them'
else
  mkdir -p "$profile_declared_dir" "$profile_probe_dir"
  cp "$FIXTURES/pos_control.sh" "$profile_declared_script"
  cp "$FIXTURES/pos_control.sh" "$profile_probe_script"
  chmod +x "$profile_declared_script" "$profile_probe_script"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    suites-profile_coverage_declared-declared frankengit-fg000a-e2e-harness-4ci g0 \
    scripts/e2e/suites/profile_coverage_declared/declared.sh any required mechanism pass \
    >"$profile_manifest"
  profile_probe_ready=true
fi

profile_rc=1
profile_terminal=''
profile_status=''
declare -a profile_uncovered_areas=() profile_unregistered=()
if [ "$profile_probe_ready" = true ]; then
  profile_rc=0
  "$profile_e2e/run_all.sh" --profile profile-coverage-probe \
    --out "$profile_root/run" --timeout 60 \
    >"$profile_root/stdout.log" 2>"$profile_root/stderr.log" || profile_rc=$?
  profile_terminal=$(grep -m1 '"kind":"suite_terminal"' \
    "$profile_root/run/receipt.ndjson" 2>/dev/null || printf '')
  if [ -n "$profile_terminal" ] && fge_json_top "$profile_terminal"; then
    profile_status=$(fge_json_unquote "${FGE_JSON[status]-\"\"}")
    if fge_json_array_strings "${FGE_JSON[manifest_uncovered_areas]-[]}"; then
      profile_uncovered_areas=("${FGE_JSON_ARRAY[@]+"${FGE_JSON_ARRAY[@]}"}")
    fi
    if fge_json_array_strings "${FGE_JSON[manifest_unregistered]-[]}"; then
      profile_unregistered=("${FGE_JSON_ARRAY[@]+"${FGE_JSON_ARRAY[@]}"}")
    fi
  fi
fi

# The same profile must refuse a newly discovered nested script under its
# declared area. Its flattened id contains an extra hyphen, but its ownership
# comes from the top-level path component, so it cannot escape into the
# informational uncovered-area bucket.
profile_nested_rc=1
profile_nested_stderr=''
if [ "$profile_probe_ready" = true ]; then
  mkdir -p "$profile_nested_dir"
  cp "$FIXTURES/pos_control.sh" "$profile_nested_script"
  chmod +x "$profile_nested_script"
  profile_nested_rc=0
  "$profile_e2e/run_all.sh" --profile profile-coverage-probe \
    --out "$profile_root/nested" --timeout 60 \
    >"$profile_root/nested-stdout.log" 2>"$profile_root/nested-stderr.log" || profile_nested_rc=$?
  profile_nested_stderr=$(<"$profile_root/nested-stderr.log")
fi

fge_phase assert
fge_assert_eq FG-000A-ST-PROFILE-SCOPED-RC 0 "$profile_rc" \
  'an area-scoped profile still runs and passes its declared surface'
fge_assert_eq FG-000A-ST-PROFILE-SCOPED-STATUS pass "$profile_status" \
  'the controlled scoped profile retains its passing terminal status'
fge_assert_cmd FG-000A-ST-PROFILE-SCOPED-ID 'the scoped receipt records the declared script under its repository ID' \
  grep -Fq '"script_id":"suites-profile_coverage_declared-declared"' "$profile_root/run/receipt.ndjson"
fge_assert_eq FG-000A-ST-PROFILE-SCOPED-UNREGISTERED 0 "${#profile_unregistered[@]}" \
  'a suite in an unowned area is not misreported as unregistered in the owned area'
fge_assert_contains FG-000A-ST-PROFILE-UNCOVERED-NAME \
  "${profile_uncovered_areas[*]}" suites-profile_coverage_probe \
  'the receipt names the planted undeclared area rather than hiding it by scope'
fge_assert_eq FG-000A-ST-PROFILE-NESTED-RC 1 "$profile_nested_rc" \
  'a nested suite under a profile-owned directory makes the exact-set gate fail'
fge_assert_contains FG-000A-ST-PROFILE-NESTED-UNREGISTERED "$profile_nested_stderr" \
  'unregistered:[suites-profile_coverage_declared-nested-undeclared]' \
  'the nested suite is attributed to the declared area and cannot escape as uncovered'

# ---------------------------------------------------------------------------
# evidence kinds: a declared kind is counted under its own name, an undeclared
# script is never counted as end-to-end evidence, and an invented kind is
# refused by the library
# ---------------------------------------------------------------------------
fge_phase action
run_case evidence-kinds 60 1 pos_control.sh pos_kind_declared.sh
kinds_receipt=$CASE_RECEIPT
kind_of() { # script id -> evidence_kind from its suite_script record
  local line
  line=$(grep '"kind":"suite_script"' "$kinds_receipt" 2>/dev/null | grep -F "\"script_id\":\"$1\"" | head -1)
  if [ -n "$line" ] && fge_json_top "$line"; then
    fge_json_unquote "${FGE_JSON[evidence_kind]-\"\"}"
  fi
}
kinds_declared=$(kind_of selftests-fixtures-pos_kind_declared)
kinds_undeclared=$(kind_of selftests-fixtures-pos_control)
kinds_totals=''
kinds_line=$(grep -m1 '"kind":"suite_terminal"' "$kinds_receipt" 2>/dev/null || printf '')
if [ -n "$kinds_line" ] && fge_json_top "$kinds_line"; then
  kinds_totals=${FGE_JSON[evidence_kinds]-}
fi
kinds_rc=$CASE_RC
run_case evidence-kind-invalid 60 1 neg_kind_invalid.sh
fge_phase assert
fge_assert_eq FG-000A-ST-KIND-RC 0 "$kinds_rc" \
  'a declared-kind control and an undeclared control both pass'
fge_assert_eq FG-000A-ST-KIND-DECLARED e2e-binary "$kinds_declared" \
  'a script declaring fge_kind e2e-binary is reported under that kind'
fge_assert_eq FG-000A-ST-KIND-UNDECLARED undeclared "$kinds_undeclared" \
  'a script that declares no kind is reported as undeclared, never as e2e evidence'
fge_assert_eq FG-000A-ST-KIND-TOTALS \
  '{"e2e-binary":{"started":1,"passed":1},"undeclared":{"started":1,"passed":1}}' "$kinds_totals" \
  'the suite terminal totals scripts per kind instead of summing them'
fge_assert_eq FG-000A-ST-KIND-INVALID-RC 1 "$CASE_RC" \
  'an invented evidence kind makes the script fail rather than be counted'
fge_assert_ne FG-000A-ST-KIND-INVALID-DISP ok "$CASE_DISPOSITION" \
  'the invented-kind script does not receive a passing disposition'
fge_phase action
run_case evidence-kind-timeout 3 1 neg_timeout_declared.sh
timeout_kind=''
timeout_line=$(grep -m1 '"kind":"suite_script"' "$CASE_RECEIPT" 2>/dev/null || printf '')
if [ -n "$timeout_line" ] && fge_json_top "$timeout_line"; then
  timeout_kind=$(fge_json_unquote "${FGE_JSON[evidence_kind]-\"\"}")
fi
fge_phase assert
fge_assert_eq FG-000A-ST-KIND-TIMEOUT-DISP timeout "$CASE_DISPOSITION" \
  'the declared-kind fixture still outlives the wall budget'
fge_assert_eq FG-000A-ST-KIND-TIMEOUT-KIND e2e-binary "$timeout_kind" \
  'a script the runner had to stop is counted under the kind it declared'

# ---------------------------------------------------------------------------
# evidence retention
# ---------------------------------------------------------------------------
fge_preserve "$CASES" 'self-test case outputs, receipts and run_all stderr'
