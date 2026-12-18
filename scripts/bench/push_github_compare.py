#!/usr/bin/env python3
"""Capped-rate GitHub push comparison wrapper around `scripts/bench/push_workload.py`
(`frankengit-epic-zy8q.72`).

Enforces:
- Hard offered-rate cap (`--max-offered-per-min`, refusing uncapped or over-cap steps).
- Immediate stop at the FIRST throttle signal (HTTP 429, secondary-rate-limit 403,
  or any Retry-After header) with zero retries past throttle (`stop_on_throttle=True`,
  `max_retries=0` for throttle events).
- Private `0600` operator-owned credential file custody and zero credential material
  in any log, NDJSON, or summary artifact.
- Refusal to execute inside GitHub Actions (DSR-only / operator-host policy).
- Explicit `frankengit.benchmark.evidence.v1` labeling stating the rate cap and
  marking results strictly as a capped comparison, never GitHub's capacity.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import push_workload as pw  # noqa: E402

HARD_MAX_OFFERED_PER_MIN = 60.0
DEFAULT_RATE_CAP_PER_MIN = 30.0
COMPARISON_LABEL = "capped_rate_comparison_not_github_capacity"

_AUTH_HEADER_VALUE_RE = re.compile(
    r"(?im)(?:authorization|proxy-authorization|x-frankengit-proxy-auth|cookie)\s*:\s*([^\r\n]+)"
)
_INLINE_TOKEN_VALUE_RE = re.compile(r"(?i)\b(?:bearer|basic|token)[ \t]+([^\s'\"]+)")
_GH_TOKEN_SURVIVOR_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{6,}"
)
_URL_USERINFO_VALUE_RE = re.compile(r"https?://([^/\s:@]+):([^/\s@]+)@")


class GitHubCompareGuardError(ValueError):
    """Typed refusal from rate-cap, custody, CI, or artifact-labeling guards."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def refuse_github_actions(env: Mapping[str, str] | None = None) -> None:
    """Refuse execution inside GitHub Actions fail-closed."""
    src = env if env is not None else os.environ
    if src.get("GITHUB_ACTIONS", "").lower() == "true" or src.get("GITHUB_WORKFLOW"):
        raise GitHubCompareGuardError(
            "github_actions_forbidden",
            "push_bench_github must run on demand from an operator host, never on GitHub Actions",
        )


def validate_rate_cap(steps: Sequence[float], max_offered_per_min: float) -> None:
    """Enforce a positive finite offered-rate cap and verify every step stays within it."""
    if max_offered_per_min <= 0.0 or max_offered_per_min > HARD_MAX_OFFERED_PER_MIN:
        raise GitHubCompareGuardError(
            "invalid_rate_cap",
            f"rate cap {max_offered_per_min} must be in (0, {HARD_MAX_OFFERED_PER_MIN}]",
        )
    if not steps:
        raise GitHubCompareGuardError("empty_steps", "at least one offered-rate step is required")
    for s in steps:
        if s <= 0.0 or s > max_offered_per_min:
            raise GitHubCompareGuardError(
                "step_exceeds_rate_cap",
                f"requested step {s}/min exceeds declared rate cap {max_offered_per_min}/min",
            )


def validate_github_target_url(target_url: str, expected_org: str) -> str:
    """Ensure the target URL is a clean HTTPS URL targeting the dedicated test
    organization, with zero embedded userinfo credentials."""
    if not expected_org or "/" in expected_org or expected_org.strip() != expected_org:
        raise GitHubCompareGuardError(
            "invalid_expected_org", f"expected_org {expected_org!r} must be a single org slug"
        )
    parts = urlsplit(target_url)
    if parts.scheme != "https":
        raise GitHubCompareGuardError(
            "insecure_scheme_refused",
            f"GitHub target URL must use https://, got {parts.scheme!r}",
        )
    if "@" in parts.netloc or parts.username or parts.password:
        raise GitHubCompareGuardError(
            "inline_url_credentials_forbidden",
            "target URL must not contain embedded credentials; use --token-file",
        )
    host = (parts.hostname or "").lower()
    if host != "github.com":
        raise GitHubCompareGuardError(
            "non_github_host_refused",
            f"expected github.com host, got {host!r}",
        )
    path_segs = [seg for seg in parts.path.split("/") if seg]
    if len(path_segs) != 2 or path_segs[0].lower() != expected_org.lower():
        raise GitHubCompareGuardError(
            "org_mismatch_refused",
            f"target path {parts.path!r} does not target dedicated test org {expected_org!r}",
        )
    return pw.sanitize_url(target_url)


def read_private_token_file(path: Path) -> str:
    """Read an operator-owned private (0600, non-symlink) credential file fail-closed."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise GitHubCompareGuardError("token_file_unreadable", f"cannot stat token file: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise GitHubCompareGuardError("token_file_symlink_refused", "token file must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise GitHubCompareGuardError("token_file_not_regular", "token file must be a regular file")
    if (st.st_mode & 0o077) != 0:
        raise GitHubCompareGuardError(
            "token_file_permissions_too_wide",
            f"token file mode {oct(st.st_mode & 0o777)} must be owner-only (0600)",
        )
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise GitHubCompareGuardError("empty_token_file", "token file cannot be empty")
    return token


def redact_and_assert_clean(text: str, secrets: Sequence[str]) -> str:
    """Redact credentials and fail closed if any secret literal or unredacted
    auth header / token / URL credential survives."""
    cleaned = pw.redact_secrets(text, secrets)
    for sec in secrets:
        if sec and sec in cleaned:
            raise GitHubCompareGuardError(
                "credential_leak_detected", "literal credential survived redaction"
            )
    for m in _AUTH_HEADER_VALUE_RE.finditer(cleaned):
        if m.group(1).strip() != "<REDACTED>":
            raise GitHubCompareGuardError(
                "credential_leak_detected",
                "forbidden credential pattern (unredacted_auth_header) survived redaction",
            )
    for m in _INLINE_TOKEN_VALUE_RE.finditer(cleaned):
        val = m.group(1).strip()
        if val != "<REDACTED>" and len(val) >= 6:
            raise GitHubCompareGuardError(
                "credential_leak_detected",
                "forbidden credential pattern (unredacted_inline_token) survived redaction",
            )
    if _GH_TOKEN_SURVIVOR_RE.search(cleaned):
        raise GitHubCompareGuardError(
            "credential_leak_detected",
            "forbidden credential pattern (github_token_literal) survived redaction",
        )
    for m in _URL_USERINFO_VALUE_RE.finditer(cleaned):
        if m.group(2) != "<REDACTED>":
            raise GitHubCompareGuardError(
                "credential_leak_detected",
                "forbidden credential pattern (unredacted_url_userinfo) survived redaction",
            )
    return cleaned


def validate_github_comparison_artifact(doc: dict[str, Any]) -> None:
    """Verify AC4 labeling: explicit rate cap and non-capacity comparison label."""
    if doc.get("schema") != pw.ARTIFACT_SCHEMA:
        raise GitHubCompareGuardError("invalid_schema", f"expected {pw.ARTIFACT_SCHEMA!r}")
    if doc.get("comparison_label") != COMPARISON_LABEL:
        raise GitHubCompareGuardError(
            "missing_comparison_label",
            f"comparison_label must equal {COMPARISON_LABEL!r}",
        )
    cap = doc.get("rate_cap_offered_per_min")
    if isinstance(cap, bool) or not isinstance(cap, (int, float)) or cap <= 0.0 or cap > HARD_MAX_OFFERED_PER_MIN:
        raise GitHubCompareGuardError("invalid_artifact_rate_cap", f"bad rate_cap_offered_per_min: {cap!r}")
    if doc.get("stop_on_throttle") is not True:
        raise GitHubCompareGuardError("stop_on_throttle_required", "stop_on_throttle must be true")
    non_claim = str(doc.get("non_claim", "")).lower()
    if "capped" not in non_claim or "not github's capacity" not in non_claim:
        raise GitHubCompareGuardError(
            "missing_non_claim_wording",
            "non_claim must state capped comparison and 'not GitHub's capacity'",
        )


def run_github_comparison(
    *,
    target_url: str,
    expected_org: str,
    token_file: Path,
    repo_root: Path,
    out_ndjson: Path,
    summary_out: Path,
    git_bin: str = "git",
    agents: int = 2,
    steps: Sequence[float] = (10.0, 20.0),
    max_offered_per_min: float = DEFAULT_RATE_CAP_PER_MIN,
    step_seconds: float = 15.0,
    aa_control: bool = True,
    allow_non_github_test_url: bool = False,
) -> dict[str, Any]:
    refuse_github_actions()
    validate_rate_cap(steps, max_offered_per_min)
    if allow_non_github_test_url:
        safe_url = pw.sanitize_url(target_url)
    else:
        safe_url = validate_github_target_url(target_url, expected_org)
    token = read_private_token_file(token_file)
    sha = pw._resolve_git_sha(repo_root, git_bin)
    trace = pw.extract_trace(repo_root, pw.DEFAULT_TRACE_RANGE, git_bin=git_bin)

    with tempfile.TemporaryDirectory(prefix="fg-zy8q72-") as tmp:
        wdir = Path(tmp)
        baseline = pw.run_pass(
            variant="baseline",
            sha=sha,
            target_url=target_url,
            token=token,
            work_dir=wdir / "baseline",
            agents=agents,
            steps=steps,
            step_seconds=step_seconds,
            main_every=4,
            max_retries=0,
            trace=trace,
            stop_on_throttle=True,
            git_bin=git_bin,
        )
        aa_res = None
        if aa_control and not baseline.get("throttled_stop", False):
            aa_res = pw.run_pass(
                variant="aa_control",
                sha=sha,
                target_url=target_url,
                token=token,
                work_dir=wdir / "aa_control",
                agents=agents,
                steps=steps,
                step_seconds=step_seconds,
                main_every=4,
                max_retries=0,
                trace=trace,
                stop_on_throttle=True,
                git_bin=git_bin,
            )

    non_claim_text = (
        f"Capped-rate comparison at max {max_offered_per_min}/min on a dedicated test "
        "organization, stopping at the first throttle signal; these numbers are a "
        "capped comparison, not GitHub's capacity, and feed no hosted write ceiling."
    )
    replay_cmd = (
        "scripts/e2e/live/push_bench_github.sh "
        f"--max-offered-per-min {max_offered_per_min}"
    )
    ndjson_text, _terminal = pw.build_evidence_ndjson(
        repo_root=repo_root,
        sha=sha,
        target_label=safe_url,
        build_profile="external-github-capped",
        fg_bin_sha256=None,
        agents=agents,
        steps=steps,
        step_seconds=step_seconds,
        trace_range=pw.DEFAULT_TRACE_RANGE,
        replay_command=replay_cmd,
        baseline_pass=baseline,
        aa_pass=aa_res,
        server_metadata={
            "mode": "external_github_capped",
            "comparison_label": COMPARISON_LABEL,
            "rate_cap_offered_per_min": max_offered_per_min,
            "stop_on_throttle": True,
            "expected_org": expected_org,
            "non_claim": non_claim_text,
        },
    )
    ndjson_raw = redact_and_assert_clean(ndjson_text, [token])

    throttled_stopped = bool(
        baseline.get("throttled_stop")
        or baseline.get("throttle_onset_offered_per_min") is not None
    )
    summary: dict[str, Any] = {
        "schema": pw.ARTIFACT_SCHEMA,
        "schema_version": pw.ARTIFACT_SCHEMA_VERSION,
        "bead": "frankengit-epic-zy8q.72",
        "sha": sha,
        "target": safe_url,
        "comparison_label": COMPARISON_LABEL,
        "rate_cap_offered_per_min": max_offered_per_min,
        "steps_offered_per_min": list(steps),
        "stop_on_throttle": True,
        "baseline_throttled_stop": throttled_stopped,
        "baseline_sustained_accepted_per_min": baseline["sustained_accepted_per_min"],
        "baseline_throttle_onset_per_min": baseline["throttle_onset_offered_per_min"],
        "baseline_samples": len(baseline["samples"]),
        "aa_control_ran": aa_res is not None,
        "aa_sustained_accepted_per_min": aa_res["sustained_accepted_per_min"] if aa_res else None,
        "non_claim": non_claim_text,
    }
    validate_github_comparison_artifact(summary)
    summary_raw = redact_and_assert_clean(json.dumps(summary, indent=2, sort_keys=True) + "\n", [token])

    out_ndjson.parent.mkdir(parents=True, exist_ok=True)
    out_ndjson.write_text(ndjson_raw, encoding="utf-8")
    summary_out.parent.mkdir(parents=True, exist_ok=True)
    summary_out.write_text(summary_raw, encoding="utf-8")
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Capped-rate GitHub push comparison (frankengit-epic-zy8q.72)."
    )
    parser.add_argument("--target-url", required=True, help="Dedicated GitHub test-org repo HTTPS URL.")
    parser.add_argument("--expected-org", required=True, help="Dedicated test organization slug.")
    parser.add_argument("--token-file", required=True, help="Operator-owned 0600 file containing token.")
    parser.add_argument("--out", required=True, help="Output frankengit.benchmark.evidence.v1 NDJSON path.")
    parser.add_argument("--summary-out", required=True, help="Output summary JSON path.")
    parser.add_argument("--git", default="git")
    parser.add_argument("--agents", type=int, default=2)
    parser.add_argument("--steps", default="10,20")
    parser.add_argument("--max-offered-per-min", type=float, default=DEFAULT_RATE_CAP_PER_MIN)
    parser.add_argument("--step-seconds", type=float, default=15.0)
    parser.add_argument("--no-aa-control", action="store_true")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[2]
    run_github_comparison(
        target_url=args.target_url,
        expected_org=args.expected_org,
        token_file=Path(args.token_file).resolve(),
        repo_root=repo_root,
        out_ndjson=Path(args.out).resolve(),
        summary_out=Path(args.summary_out).resolve(),
        git_bin=args.git,
        agents=args.agents,
        steps=pw._parse_steps(args.steps),
        max_offered_per_min=args.max_offered_per_min,
        step_seconds=args.step_seconds,
        aa_control=not args.no_aa_control,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
