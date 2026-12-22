# Bounded native issue search

`fg issue search` filters authority-selected native issue snapshots. It uses the existing retained-head issue reader. The forge predicate and bounded pagination engine are shared by the local CLI, authenticated repository HTTP adapter, and `frankengit_issue_search` MCP tool.

```sh
frankengit issue search "$STORAGE" "$TENANT" "$REPOSITORY" --trusted-local \
  --state open --label bug --query 'timeout' --limit 25 --max-scan 1000
```

The local interface assumes operator-controlled storage and does not provide remote authentication or per-issue ACLs. It opens only an existing repository, supports explicit `--object-format sha1|sha256`, never admits a transaction, and emits its result only after node shutdown succeeds.

## Matching and limits

All supplied predicates are conjunctive. `--state` accepts `open`, `closed`, or `all` (the default). `--opened-by` matches the original principal, not the latest actor. Repeated `--label` values require every exact label and must be unique; at most 32 bounded labels are accepted. CLI input order is normalized to the issue label ordering.

`--assignee <principal-id>` selects issues whose assignment set contains that
exact principal. `--assignee none` selects issues with an empty assignment set;
omission accepts either. Assignments are evaluated at the selected snapshot,
independently of the original opener and latest actor. Assignment metadata
confers no authentication, membership, or read permission.

`--milestone N` selects the positive repository-local milestone number;
`--milestone none` selects issues without a milestone. Omission imposes no
membership filter. This uses the issue's membership at the selected snapshot,
including for closed milestones, and grants no access. See
[native milestones](NATIVE_MILESTONES.md) for membership commands and progress.

`--query` is a literal, nonempty UTF-8 string of at most 256 bytes without NUL. It matches the title OR body independently; comment text is not searched and a match cannot span those fields. Default case handling folds ASCII only. `--case-sensitive` requires a query and preserves all bytes. Neither mode performs regex evaluation, Unicode normalization, stemming, fuzzy ranking or locale-dependent matching. The reusable matcher has linear text work and no per-issue text-copy allocation.

`--limit` bounds returned matches (1..100; default 50). `--max-scan` independently bounds examined issues (1..1000; default 1000). The engine obtains ascending source pages of at most 100 issues and makes at most ten page reads. The reader remains responsible for authorization, retained-snapshot verification, runtime cancellation and storage budgets. This is a bounded scan, not an indexed-search performance claim.

## Continuation and completeness

The JSON `issue_search_page` includes the exact `snapshot_token`, normalized `query`, `scanned`, `count`, `complete`, `stop_reason`, `has_more_candidates`, and `next_after`.

- `exhausted`: all candidates after the requested cursor were examined; `complete=true`, `next_after=null`.
- `result_limit`: the match limit stopped the scan while candidates remained.
- `scan_limit`: the scan ceiling stopped it while candidates remained, possibly with zero matches.

A partial result does not prove another match exists. An empty partial page is NOT a complete no-match result. Continue with the same filters and `--after <next_after> --expected-head <snapshot_token>`. The cursor is the last examined issue number, including nonmatches; unread candidates in an already fetched page are not skipped. Changing the predicate intentionally starts a different query over that suffix; the cursor is not a query-authentication token.

Every page must name the first selected head. An unavailable retained head, changed returned head, invalid ordering/cursor, corrupt examined snapshot, cancellation, or source error refuses the operation; accumulated matches are not emitted as a successful partial result. Ordinary writes do not authorize refreshing a query to a different snapshot. Search changes no refs and creates no transaction.

## Authenticated HTTP adapter

With the repository issue API enabled in the existing server profile, POST `{repository-route}/api/v1/issues/search` accepts an `application/x-www-form-urlencoded` body. Search uses the independent `issues-read` credential grant: Git read/write and issue-write permissions do not imply it. Authentication and repository-route checks run before consuming search input. The endpoint has no publication path and rejects `Idempotency-Key` headers; its errors do not claim an ambiguous mutation or a canonical refusal.

```sh
curl --request POST \
  --header "Authorization: Bearer $TOKEN" \
  --data-urlencode 'query=timeout' \
  --data-urlencode 'state=open' \
  --data-urlencode 'label=bug' \
  --data-urlencode 'limit=25' \
  --data-urlencode 'max_scan=1000' \
  "$REPOSITORY_URL/api/v1/issues/search"
```

Form fields are `query`, `state`, `opened_by`, `assignee` (a principal ID or `none`), `case_sensitive` (`true` or `false`),
`milestone` (a positive number or `none`), repeated `label`, `limit`, `max_scan`,
`after`, and `expected_head`. All non-label fields are singletons. All match,
limit, and continuation semantics above apply. Predicate text stays in the
request body rather than the URL; query-string parameters and GET search are not
accepted. Mutation fields, caller-selected principals, storage paths,
tenant/repository selectors, duplicate singleton fields, malformed percent
encodings, invalid UTF-8 and NUL are refused. `opened_by`, `assignee`, and `milestone` are only
filters, never authentication or authorization inputs. JSON query echoes use
`milestone: null`, `"none"`, or an integer; a historical missing field means no
milestone predicate.
The `assignee` query echo is `null`, `"none"`, or the exact principal ID string;
a missing historical field means no assignment predicate.

The adapter retains the existing body/framing ceilings, response-byte ceiling, no-store/private-authorization response handling, and runtime deadline checks. It rechecks the deadline during response rendering and assembles a complete bounded JSON body before emitting success. The existing listener remains a loopback capability profile with externally terminated TLS, repository-wide issue grants, and no new per-issue ACL or hosted-IAM claim.

Search accepts its bounded POST body whether it arrives with the request headers
or after an explicit `100 Continue`. Its typed read classification selects the
read quota and leaves writer permits and mutation quotas available to writes.
GET list/history bodies remain forbidden. Transport or quota refusal does not
create a transaction or imply an unknown mutation outcome.

## Browser adapter

The existing `/ui/issues/` triage form exposes the same exact-principal and
`none` assignment predicates through its **Assigned principal** field. Leave it
blank to include both assigned and unassigned issues. History pages also link
to searches for a displayed assignee or for unassigned issues at that history's
snapshot. Continuation retains the original predicate, head and candidate
cursor even if the form changes. The browser validates the echoed assignment
predicate and each row's assignment membership before displaying results.
See [browser issue triage](BROWSER_ISSUE_TRIAGE.md) for cancellation and bounds.

## MCP adapter

`frankengit_issue_search` is available with the existing issue-read launch grant.
A sponsored agent also needs the current canonical `ISSUES_READ` credential
scope. Issue-write and PR-read scopes do not authorize issue search, and neither
assignment filters nor a retained snapshot can revive a revoked credential.
The launch flags remain a separate ceiling on what the credential may call.

```json
{
  "name": "frankengit_issue_search",
  "arguments": {
    "query": "timeout",
    "state": "open",
    "assignee": "none",
    "labels": ["bug"],
    "milestone": "none",
    "limit": 5,
    "max_scan": 100
  }
}
```

The tool accepts `query`, `state`, `opened_by`, `assignee`, `labels`, `milestone`,
`case_sensitive`, `limit`, `max_scan`, `after`, `expected_head`, and optional
`render`. It uses the same matching and scan limits above, with the existing MCP
metadata result bound of 1..20 matches (default 5). `labels` is an array of unique
strings whose order is normalized. Issue numbers, milestone numbers, and cursors
are canonical decimal strings; bounded `limit`, `max_scan`, `scanned`, and `count`
are JSON integers. `milestone: "none"` and `assignee: "none"` select unassigned
metadata; omitting either imposes no corresponding restriction.

The result's `filters` object echoes the normalized predicates, and its
`issue_search_page` includes `snapshot_token`, `scanned`, `count`, `complete`,
`stop_reason`, `has_more_candidates`, `next_after`, and matching `issues`. Continue
an incomplete page with the same filters, its `next_after` as `after`, and its
`snapshot_token` as `expected_head`. Empty partial pages still require this
continuation. A later assignment change leaves the old snapshot's search
unchanged, including after restarting the MCP process.

Optional `render` uses the existing source-bound metadata rendering profiles
beside unchanged canonical bodies. All issue text and filter echoes remain
untrusted data. Principal overrides, retry keys, expected mutation versions,
storage paths, and tenant/repository selectors are rejected. Search has no
publication path. See [the MCP server guide](MCP_READ_ONLY_SERVER.md) for launch,
credential, framing, and output-budget behavior.

## Verification scope

Tests cover predicate boundaries and ASCII/UTF-8 behavior, scalar literal equivalence, exact-head continuation, sparse issue numbering, empty partial pages, result/scan-limit interactions, source errors, malformed pages, exhausted tails, parser rejection, and JSON completeness metadata. Exhaustive small-pattern pagination tests compare all eight-issue match patterns across result and scan limits against a scalar filter. HTTP tests cover read-only route classification, bounded form semantics, authority-field rejection, error outcomes, exact response ceilings, and deadline refusal. These are deterministic unit/contract tests, not a claim of a completed discussion/inbox product, indexed search, or executed deployment conformance.
