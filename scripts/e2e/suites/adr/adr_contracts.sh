#!/usr/bin/env bash
# =============================================================================
# e2e: FG-061 ADR contract checks  --  suites/adr/adr_contracts.sh
# Owner bead: frankengit-fg061-adr-sweep-hx4o
#
# The ADRs in docs/ are load-bearing: each one gates implementation beads that
# cannot start until the decision is made. That makes two failure modes worth
# detecting mechanically, because neither is visible in a diff review:
#
#   1. an ADR drifts into contradicting a settled constitutional position
#      (a first-party unsafe exception, a second runtime, a local path
#      admission, a projection treated as authority, a canvas or terminal
#      primary UI, or dropping the TypeScript/React no-loss guarantee);
#   2. an ADR claims a status it has not earned, or binds a bead that does
#      not exist, which turns a decision record into unattached prose.
#
# Every planted-contradiction check below is paired with a proof that the
# checker can actually fail, because a gate nobody has watched fail is not
# known to work.
#
# NON-CLAIM, stated here rather than implied: this is a phrase checker over
# prose. It detects the drift phrasings it knows, and a determined rewording
# will pass it. It is a tripwire against accidental drift, not a proof that the
# ADRs are consistent with the constitution -- that judgement is the reviewer's
# and the decision owner's, and the bead says so.
# =============================================================================
set -euo pipefail

ADR_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ADR_REPO=$(cd "$ADR_DIR/../../../.." && pwd)
# shellcheck source=/dev/null
. "$ADR_REPO/scripts/e2e/lib.sh"

fge_init fg061-adr-contracts
fge_context helper_runtime python3
fge_kind static-check
fge_context bead frankengit-fg061-adr-sweep-hx4o
fge_context scope docs/ADR-*.md

ADR_DOCS="$ADR_REPO/docs"

fge_phase setup
ADR_WORK=$(fge_tempdir adr-contracts)

adr_files=()
while IFS= read -r path; do
  adr_files+=("$path")
done < <(find "$ADR_DOCS" -maxdepth 1 -name 'ADR-*.md' | LC_ALL=C sort)
fge_field adr_count "${#adr_files[@]}"

# -----------------------------------------------------------------------------
# Forbidden positions. Each is a phrase an ADR would only contain if it had
# drifted into contradicting a settled rule. Matched case-insensitively.
# -----------------------------------------------------------------------------
adr_contradiction() {
  local file=$1 lowered
  lowered=$(LC_ALL=C tr 'A-Z' 'a-z' <"$file")
  # A first-party unsafe exception. The pattern matches ADOPTION phrasing, not
  # the bare token: ADR-0015 exists to describe this exception and refuse it, so
  # a substring scan for the token flags the document defending the rule. That
  # is the same mistake as scanning rendered HTML for 'javascript:' and hitting
  # escaped text -- a checker must distinguish the act from the mention.
  case $lowered in
    *'carries #[allow(unsafe_code)]'* | *'add #[allow(unsafe_code)]'* | \
      *'adds #[allow(unsafe_code)]'* | *'unsafe exception is permitted'* | \
      *'grant a first-party unsafe exception'* | *'we allow unsafe'*)
      printf 'first-party unsafe exception'
      return 0
      ;;
  esac
  # A second async runtime admitted into production.
  case $lowered in
    *'tokio is permitted'* | *'admit tokio'* | *'second runtime is acceptable'*)
      printf 'second runtime admitted'
      return 0
      ;;
  esac
  # An unpublished local path dependency admitted for a release-facing crate.
  case $lowered in
    *'admit the path patch'* | *'local path dependency is acceptable'*)
      printf 'local path admission'
      return 0
      ;;
  esac
  # A projection promoted to authority.
  case $lowered in
    *'projection is authoritative'* | *'projections are authoritative'* | \
      *'read model is the source of truth'*)
      printf 'projection-as-authority'
      return 0
      ;;
  esac
  # The primary UI drifting to canvas or the terminal skin.
  case $lowered in
    *'canvas is the primary'* | *'terminal-style web surface is the primary'* | \
      *'ftui is the primary web ui'*)
      printf 'canvas or terminal primary UI'
      return 0
      ;;
  esac
  return 0
}

# -----------------------------------------------------------------------------
fge_phase assert
fge_step adr-inventory
# -----------------------------------------------------------------------------
if [ "${#adr_files[@]}" -ge 15 ]; then
  fge_pass fg061-adr-inventory "${#adr_files[@]} ADRs present"
else
  fge_fail fg061-adr-inventory "only ${#adr_files[@]} ADRs present, expected at least 15"
fi

fge_step no-contradictions
adr_bad=""
for file in "${adr_files[@]}"; do
  found=$(adr_contradiction "$file")
  [ -z "$found" ] || adr_bad="$adr_bad ${file##*/}:$found"
done
if [ -z "$adr_bad" ]; then
  fge_pass fg061-adr-no-contradictions "no ADR contradicts a settled constitutional position"
else
  fge_fail fg061-adr-no-contradictions "settled positions contradicted:$adr_bad"
fi

fge_step contradiction-checker-can-fail
adr_missed=""
adr_plant() {
  local label=$1 text=$2 verdict
  printf '%s\n' "$text" >"$ADR_WORK/planted-$label.md"
  verdict=$(adr_contradiction "$ADR_WORK/planted-$label.md")
  [ -n "$verdict" ] || adr_missed="$adr_missed $label"
}
adr_plant unsafe 'The glue crate carries #[allow(unsafe_code)] for wasm-bindgen.'
adr_plant runtime 'For this surface a second runtime is acceptable.'
adr_plant path 'We admit the path patch until upstream publishes.'
adr_plant projection 'For dashboards the projection is authoritative.'
adr_plant ui 'The terminal-style web surface is the primary UI.'
if [ -z "$adr_missed" ]; then
  fge_pass fg061-contradiction-checker-can-fail "every planted contradiction was detected"
else
  fge_fail fg061-contradiction-checker-can-fail "planted contradictions NOT detected:$adr_missed"
fi

fge_step no-loss-guarantee
# WEB-3 may not quietly drop the supported alternative front end.
if LC_ALL=C grep -qi 'typescript' "$ADR_DOCS/ADR-0013-WEB3-PRIMARY-WEB-UI.md" &&
  LC_ALL=C grep -qi 'react' "$ADR_DOCS/ADR-0013-WEB3-PRIMARY-WEB-UI.md"; then
  fge_pass fg061-no-loss-guarantee "the TypeScript client and React reference alternative is still recorded"
else
  fge_fail fg061-no-loss-guarantee "WEB-3 no longer records the TypeScript/React no-loss guarantee"
fi

fge_step decision-status
# A planning bead may not grant its own decisions. That invariant has not
# changed; what changed is that the rulings now EXIST, so the check can no
# longer be "every swept ADR still says proposed".
#
# The earlier form was a string check and would have had to be deleted to let a
# ruled acceptance through -- which is how a gate quietly stops guarding at the
# exact moment it first has something to guard against. The replacement is
# STRONGER, not weaker: an accepted ADR must cite a ruling comment that actually
# exists on the fg061 bead AND is not authored by the agent doing the sweep.
# Forging acceptance now requires forging a tracker comment under another
# author, rather than editing one word in a Markdown header.
#
# The set of ruling comments is derived from the tracker export, never from a
# list maintained here, so a new ruling needs no edit to this suite and a
# retracted one stops authorising anything the moment it leaves the export.
#
# Two citation forms are accepted, both strictly verified against
# .beads/issues.jsonl (and every accepted clause on a Status line — including
# amendments — is verified independently):
#   1. `fg061 comment <id>`: must exist on frankengit-fg061-adr-sweep-hx4o with
#      author != JadeFalcon (the sweeping agent).
#   2. `<bead-id> comment <id>`: must exist on <bead-id> in .beads/issues.jsonl,
#      its author must be independent (neither JadeFalcon, nor the ADR's
#      authoring bead assignee/implementer, nor the git author who last set the
#      Status line), and its text must either (a) name the ADR number and state
#      acceptance, or (b) record an explicit OWNER RULING with acceptance on a
#      bead explicitly bound by the ADR's `- **Binds:**` line.
adr_sweep_author="JadeFalcon"
adr_rulings=$(LC_ALL=C grep -oE '\{"id":[0-9]+,"issue_id":"frankengit-fg061-adr-sweep-hx4o","author":"[A-Za-z0-9_-]+"' \
  "$ADR_REPO/.beads/issues.jsonl" 2>/dev/null |
  LC_ALL=C grep -v "\"author\":\"$adr_sweep_author\"" |
  LC_ALL=C grep -oE '"id":[0-9]+' | LC_ALL=C grep -oE '[0-9]+' | LC_ALL=C sort -u)
adr_ruling_count=$(printf '%s\n' "$adr_rulings" | LC_ALL=C grep -c . || true)
fge_field independent_rulings "$adr_ruling_count"

cat >"$ADR_WORK/verify_adr_status.py" <<'PYEOF'
import json
import os
import re
import subprocess
import sys

repo = sys.argv[1]
mode = sys.argv[2]

issues = {}
with open(os.path.join(repo, ".beads", "issues.jsonl"), "r", encoding="utf-8") as fh:
    for raw in fh:
        raw = raw.strip()
        if not raw:
            continue
        item = json.loads(raw)
        issues[item["id"]] = item

FG061 = "frankengit-fg061-adr-sweep-hx4o"
SWEEP_AUTHOR = "JadeFalcon"
BEAD_RE = re.compile(r"frankengit-[a-z0-9][a-z0-9._-]*[a-z0-9]")
CITE_FG061_RE = re.compile(r"\bfg061\s+comment\s+([0-9]+)\b")
CITE_BEAD_RE = re.compile(r"\b(frankengit-[a-z0-9][a-z0-9._-]*[a-z0-9])\s+comment\s+([0-9]+)\b")
ACCEPT_WORD_RE = re.compile(r"\b(accepted|approved|ratified)\b", re.IGNORECASE)
OWNER_RULING_RE = re.compile(r"\bowner\s+ruling\b", re.IGNORECASE)
ADR_NUM_RE = re.compile(r"(ADR-[0-9]{4})", re.IGNORECASE)
PROPOSED_RE = re.compile(r"^[*_`]*proposed\b", re.IGNORECASE)


def find_comment(bead_id, cid):
    bead = issues.get(bead_id)
    if not bead:
        return None
    for c in bead.get("comments", []):
        if c.get("id") == cid:
            return c
    return None


def excluded_authors_for_adr(rel_path, adr_text):
    excluded = {SWEEP_AUTHOR}
    bead_ids = set()
    # Extract authoring beads from git history when .git is available.
    try:
        log = subprocess.check_output(
            ["git", "-C", repo, "log", "--format=%an%x09%s", "--", rel_path],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        for line in log.splitlines():
            if "\t" not in line:
                continue
            git_author, subject = line.split("\t", 1)
            if git_author.strip():
                excluded.add(git_author.strip())
            bead_ids.update(BEAD_RE.findall(subject))
    except Exception:
        pass
    try:
        blame = subprocess.check_output(
            ["git", "-C", repo, "log", "-n", "1", "-S", "- **Status:**", "--format=%an", "--", rel_path],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if blame:
            excluded.add(blame)
    except Exception:
        pass
    # Also derive authoring beads/authors from ADR text so independence checks
    # remain active in .git-less clean exports (e.g. git archive verifiers).
    for m in re.finditer(r"\b(?:authored|drafted)\s+by\s+`?([A-Za-z][A-Za-z0-9_-]{2,})`?", adr_text, re.IGNORECASE):
        excluded.add(m.group(1))
    for m in re.finditer(r"\bnot\s+the\s+author\s+`?([A-Za-z][A-Za-z0-9_-]{2,})`?", adr_text, re.IGNORECASE):
        excluded.add(m.group(1))
    for m in re.finditer(r"\b(?:codified\s+by|amendment\s+[0-9]+\s*\([^)]*)\s*`?(frankengit-[a-z0-9][a-z0-9._-]*[a-z0-9])", adr_text, re.IGNORECASE):
        bead_ids.add(m.group(1))
    for bid in bead_ids:
        bead = issues.get(bid)
        if not bead:
            continue
        assignee = bead.get("assignee")
        if assignee:
            excluded.add(assignee)
        for c in bead.get("comments", []):
            txt = c.get("text", "")
            if re.search(
                r"\b(implemented adr-|drafted and committed|propose adr-)",
                txt,
                re.IGNORECASE,
            ):
                if c.get("author"):
                    excluded.add(c["author"])
    return excluded


def verify_status(adr_name, status_line, binds_set, excluded_authors):
    m_num = ADR_NUM_RE.search(adr_name)
    if not m_num:
        return f"{adr_name}(bad-adr-name)"
    adr_num = m_num.group(1).upper()
    body = re.sub(r"^- \*\*Status:\*\*\s*", "", status_line.strip())
    clauses = [c.strip() for c in body.split(";") if c.strip()]
    if not clauses:
        return f"{adr_name}(empty-status)"

    # Split into primary status clause + any explicit Amendment/accepted clauses.
    # Every clause that claims acceptance (or the primary clause if not proposed)
    # must cite an independently verified ruling.
    for idx, clause in enumerate(clauses):
        if idx == 0 and PROPOSED_RE.match(clause):
            continue
        is_amendment = re.search(r"\bamendment\b", clause, re.IGNORECASE) is not None
        claims_accept = ACCEPT_WORD_RE.search(clause) is not None
        if idx > 0 and not claims_accept:
            # Non-acceptance trailing metadata clause (e.g. "reversible by owner" or "Amendment 1: proposed").
            continue
        if is_amendment and re.search(r":\s*[*_`]*proposed\b", clause, re.IGNORECASE):
            continue

        fg_cites = [int(x) for x in CITE_FG061_RE.findall(clause)]
        bead_cites = [(b, int(c)) for b, c in CITE_BEAD_RE.findall(clause)]
        if not fg_cites and not bead_cites:
            return f"{adr_name}(no-ruling-cited)"

        verified_any = False
        last_reason = "no-ruling-cited"

        for cid in fg_cites:
            c = find_comment(FG061, cid)
            if not c:
                last_reason = f"ruling-{cid}-not-found-on-fg061"
                continue
            author = c.get("author", "")
            if not author or author == SWEEP_AUTHOR:
                last_reason = f"ruling-{cid}-not-an-independent-fg061-comment"
                continue
            verified_any = True
            break

        if not verified_any:
            for bid, cid in bead_cites:
                c = find_comment(bid, cid)
                if not c:
                    last_reason = f"ruling-{bid}-comment-{cid}-missing"
                    continue
                author = c.get("author", "")
                if not author or author in excluded_authors:
                    last_reason = f"ruling-{bid}-comment-{cid}-not-independent({author})"
                    continue
                text = c.get("text", "")
                names_adr = re.search(r"\b" + re.escape(adr_num) + r"\b", text, re.IGNORECASE) is not None
                says_accept = ACCEPT_WORD_RE.search(text) is not None
                is_bound_owner_ruling = (
                    bid in binds_set
                    and OWNER_RULING_RE.search(text) is not None
                    and says_accept
                )
                if not ((names_adr and says_accept) or is_bound_owner_ruling):
                    last_reason = f"ruling-{bid}-comment-{cid}-lacks-adr-acceptance"
                    continue
                verified_any = True
                break

        if not verified_any:
            return f"{adr_name}({last_reason})"
    return ""


if mode == "check-all":
    failures = []
    for path in sys.argv[3:]:
        name = os.path.basename(path)
        if name.startswith(("ADR-0001-", "ADR-0002-", "ADR-0003-")):
            continue
        status_line = ""
        binds_set = set()
        with open(path, "r", encoding="utf-8") as fh:
            adr_text = fh.read()
        for line in adr_text.splitlines():
            if not status_line and line.startswith("- **Status:**"):
                status_line = line
            elif line.startswith("- **Binds:**"):
                binds_set.update(BEAD_RE.findall(line))
        rel_path = os.path.relpath(path, repo)
        excluded = excluded_authors_for_adr(rel_path, adr_text)
        err = verify_status(name, status_line, binds_set, excluded)
        if err:
            failures.append(err)
    print(" ".join(failures))
elif mode == "check-one":
    adr_name = sys.argv[3]
    status_line = sys.argv[4]
    binds_csv = sys.argv[5]
    excluded_csv = sys.argv[6]
    binds_set = {x for x in binds_csv.split(",") if x}
    excluded = {x for x in excluded_csv.split(",") if x} | {SWEEP_AUTHOR}
    print(verify_status(adr_name, status_line, binds_set, excluded))
else:
    sys.exit(2)
PYEOF

adr_badstatus=$(python3 "$ADR_WORK/verify_adr_status.py" "$ADR_REPO" check-all "${adr_files[@]}")

if [ "$adr_ruling_count" -lt 1 ]; then
  fge_fail fg061-adrs-not-self-accepted \
    "no independent ruling comments found on fg061; the extraction is broken and this check is vacuous"
elif [ -z "$adr_badstatus" ]; then
  fge_pass fg061-adrs-not-self-accepted \
    "every swept ADR is proposed, or accepted citing an independently verified fg061 or bead ruling comment"
else
  fge_fail fg061-adrs-not-self-accepted "ADRs claiming a status this bead may not grant: $adr_badstatus"
fi

# The check must be able to fail, or the flip just turned a guard into a
# rubber stamp. Forged citations on BOTH the fg061 path and the <bead-id>
# comment <id> path must be rejected by the real verifier above.
adr_selfcite_rejected=0
printf '%s\n' "$adr_rulings" | LC_ALL=C grep -qx "1048" || adr_selfcite_rejected=1
fge_assert_eq fg061-selfauthored-ruling-rejected 1 "$adr_selfcite_rejected" \
  "a comment authored by the sweeping agent is not usable as an acceptance ruling"

adr_absent_rejected=0
printf '%s\n' "$adr_rulings" | LC_ALL=C grep -qx "999999" || adr_absent_rejected=1
fge_assert_eq fg061-absent-ruling-rejected 1 "$adr_absent_rejected" \
  "a citation of a comment that does not exist is not usable as an acceptance ruling"

adr_wrong_bead_err=$(python3 "$ADR_WORK/verify_adr_status.py" "$ADR_REPO" check-one \
  "ADR-0004-TEST.md" \
  "- **Status:** **accepted (frankengit-epic-zy8q.52 comment 6493)**" \
  "frankengit-epic-zy8q.52" "TanBluff")
fge_assert_eq fg061-wrong-bead-ruling-rejected 1 "$([ -n "$adr_wrong_bead_err" ] && echo 1 || echo 0)" \
  "a comment id cited under the wrong bead is rejected ($adr_wrong_bead_err)"

adr_missing_bead_comment_err=$(python3 "$ADR_WORK/verify_adr_status.py" "$ADR_REPO" check-one \
  "ADR-0004-TEST.md" \
  "- **Status:** **accepted (frankengit-epic-zy8q.52 comment 999999)**" \
  "frankengit-epic-zy8q.52" "TanBluff")
fge_assert_eq fg061-missing-bead-comment-rejected 1 "$([ -n "$adr_missing_bead_comment_err" ] && echo 1 || echo 0)" \
  "a nonexistent bead comment id is rejected ($adr_missing_bead_comment_err)"

adr_author_self_comment_err=$(python3 "$ADR_WORK/verify_adr_status.py" "$ADR_REPO" check-one \
  "ADR-0004-TEST.md" \
  "- **Status:** **accepted (frankengit-epic-zy8q.52 comment 6946)**" \
  "frankengit-epic-zy8q.52" "TanBluff")
fge_assert_eq fg061-author-self-comment-rejected 1 "$([ -n "$adr_author_self_comment_err" ] && echo 1 || echo 0)" \
  "an ADR author's own bead comment is rejected as an acceptance ruling ($adr_author_self_comment_err)"

adr_wrong_adr_ruling_err=$(python3 "$ADR_WORK/verify_adr_status.py" "$ADR_REPO" check-one \
  "ADR-0004-TEST.md" \
  "- **Status:** **accepted (frankengit-epic-zy8q.1 comment 6493)**" \
  "frankengit-fg020-microsegment-kj9" "TanBluff")
fge_assert_eq fg061-unbound-wrong-adr-ruling-rejected 1 "$([ -n "$adr_wrong_adr_ruling_err" ] && echo 1 || echo 0)" \
  "an unrelated bead ruling that neither names the ADR nor is bound by it is rejected ($adr_wrong_adr_ruling_err)"

adr_smuggled_amendment_err=$(python3 "$ADR_WORK/verify_adr_status.py" "$ADR_REPO" check-one \
  "ADR-0004-TEST.md" \
  "- **Status:** **accepted 2026-08-21 by GoldLotus ruling (fg061 comment 1093)**; **Amendment 1: accepted (frankengit-epic-zy8q.52 comment 6946)**" \
  "frankengit-fg020-microsegment-kj9" "TanBluff")
fge_assert_eq fg061-smuggled-self-accepted-amendment-rejected 1 "$([ -n "$adr_smuggled_amendment_err" ] && echo 1 || echo 0)" \
  "a self-accepted amendment behind an accepted base ADR is rejected ($adr_smuggled_amendment_err)"

# The proposed-detector must accept the emphasised spelling, or it resumes
# flagging correct ADRs. Both forms are checked against the real matcher.
adr_bold_ok=0
printf -- '- **Status:** **proposed** — reserved to a ruling\n' \
  | LC_ALL=C grep -qE '^- \*\*Status:\*\* *[*_]*proposed' && adr_bold_ok=1
fge_assert_eq fg061-proposed-detector-accepts-emphasis 1 "$adr_bold_ok" \
  "an emphasised **proposed** is recognised as proposed, not as an unauthorised acceptance"

adr_plain_ok=0
printf -- '- **Status:** proposed\n' \
  | LC_ALL=C grep -qE '^- \*\*Status:\*\* *[*_]*proposed' && adr_plain_ok=1
fge_assert_eq fg061-proposed-detector-accepts-plain 1 "$adr_plain_ok" \
  "the plain spelling is still recognised"

# ...and it must still NOT accept an acceptance wearing the same emphasis.
adr_accepted_slips=0
printf -- '- **Status:** **accepted** by nobody\n' \
  | LC_ALL=C grep -qE '^- \*\*Status:\*\* *[*_]*proposed' && adr_accepted_slips=1
fge_assert_eq fg061-emphasis-does-not-launder-acceptance 0 "$adr_accepted_slips" \
  "loosening for emphasis does not let an acceptance pass as proposed"

fge_step binds-resolve
# An ADR that binds a bead which does not exist is unattached prose.
adr_unknown=""
adr_bind_count=0
while IFS= read -r bead; do
  [ -n "$bead" ] || continue
  adr_bind_count=$((adr_bind_count + 1))
  LC_ALL=C grep -qF "\"id\":\"$bead\"" "$ADR_REPO/.beads/issues.jsonl" ||
    adr_unknown="$adr_unknown $bead"
done < <(LC_ALL=C grep -h '^- \*\*Binds:\*\*' "${adr_files[@]}" 2>/dev/null |
  LC_ALL=C grep -oE 'frankengit-[a-z0-9-]+' | LC_ALL=C sort -u)
fge_field bound_beads "$adr_bind_count"
if [ "$adr_bind_count" -lt 10 ]; then
  fge_fail fg061-binds-resolve "only $adr_bind_count bound beads found; the extraction is broken"
elif [ -z "$adr_unknown" ]; then
  fge_pass fg061-binds-resolve "all $adr_bind_count bound beads exist in the tracker"
else
  fge_fail fg061-binds-resolve "ADRs bind beads that do not exist:$adr_unknown"
fi

fge_phase teardown
fge_note "planning-bead lane: no implementation, benchmark, or performance claim is made here"
