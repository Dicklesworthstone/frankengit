#!/usr/bin/env python3
"""Repeatable agent push throughput benchmark harness for FrankenGit.

Bead: frankengit-epic-zy8q.54
Schema: frankengit.benchmark.evidence.v1 (matches crates/fgit-benchmark)

Target-agnostic by design:
- `--mode loopback` initializes a seeded repository in a fresh `fg` storage root,
  starts `fg serve-http 127.0.0.1:0 --trusted-local --allow-receive --continuous`,
  runs the ramped multi-agent workload (plus optional A-A control pass on a
  second fresh instance), runs a stock-git fsck + tip oracle, and drains `fg`
  cleanly via `--stop-file`.
- `--mode external --target-url <url>` runs the exact same workload against an
  externally hosted target (for hosted-topology and GitHub comparisons, with
  optional `--stop-on-throttle`), reading credentials only from `--token-file`
  or `--token-env` and never logging or persisting secret material.

Zero destructive shell deletion (`rm` / `shutil.rmtree`): uses
`tempfile.TemporaryDirectory` when no `--work-dir` is supplied and refuses any
pre-existing non-empty `--work-dir` fail-closed.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import platform
import re
import select
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Iterable, Sequence
from urllib.parse import urlsplit, urlunsplit

ARTIFACT_SCHEMA = "frankengit.benchmark.evidence.v1"
ARTIFACT_SCHEMA_VERSION = 1

DEFAULT_TRACE_RANGE = (
    "b72924162ff3998d1a2ee1bf3d8446b18c9e7c82..5217b71956a27a74b4f6ee896b57bf8dcdea3dc9"
)

TENANT_ID = "11" * 16
REPO_ID = "22" * 16
PRINCIPAL_ID = "33" * 16

OUTCOMES = (
    "accepted",
    "rejected_non_fast_forward",
    "refused_typed",
    "throttled",
    "transport_error",
)

REQUIRED_LOG_FIELDS = (
    "sha",
    "target",
    "step",
    "agents",
    "offered_per_min",
    "accepted_per_min",
    "outcome",
    "refusal_cause",
    "http_status",
    "latency_ms",
    "bytes_out",
    "retries",
    "elapsed_ms",
)


class PushWorkloadError(RuntimeError):
    """Typed harness failure (never silently skipped)."""


# ---------------------------------------------------------------------------
# Credential redaction & URL sanitization
# ---------------------------------------------------------------------------

_AUTH_HEADER_RE = re.compile(
    r"(?im)((?:authorization|proxy-authorization|x-frankengit-proxy-auth|cookie)\s*:\s*)[^\r\n]+"
)
_INLINE_TOKEN_RE = re.compile(
    r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{6,}"
)
_URL_USERINFO_RE = re.compile(r"(https?://)([^/\s:@]+):([^/\s@]+)@")
_GH_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}\b")


def sanitize_url(url: str) -> str:
    """Strip any userinfo/credentials from a URL before logging or recording."""
    parts = urlsplit(url)
    if "@" in parts.netloc:
        hostport = parts.netloc.rsplit("@", 1)[1]
        return urlunsplit((parts.scheme, hostport, parts.path, parts.query, ""))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def redact_secrets(text: str, secrets: Iterable[str] = ()) -> str:
    """Remove literal secrets, HTTP auth headers, inline tokens, and URL creds."""
    if not text:
        return text
    out = text
    for secret in secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, "<REDACTED>")
    out = _AUTH_HEADER_RE.sub(r"\1<REDACTED>", out)
    out = _INLINE_TOKEN_RE.sub(r"\1 <REDACTED>", out)
    out = _URL_USERINFO_RE.sub(r"\1<REDACTED>@", out)
    out = _GH_TOKEN_RE.sub("<REDACTED>", out)
    return out


# ---------------------------------------------------------------------------
# Trace extraction from pinned Git history
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class TraceEntry:
    commit_sha: str
    timestamp_s: int
    inter_arrival_s: float
    files_changed: int
    added_lines: int
    deleted_lines: int
    payload_bytes: int
    touches_jsonl: bool


def extract_trace(
    repo_path: Path,
    rev_range: str,
    git_bin: str = "git",
) -> list[TraceEntry]:
    """Deterministically extract commit inter-arrival times and sizes from a pinned range."""
    if not rev_range or ".." not in rev_range:
        raise PushWorkloadError(
            f"trace range must be an explicit pinned range `<base>..<head>`, got {rev_range!r}"
        )
    proc = subprocess.run(
        [
            git_bin,
            "-C",
            str(repo_path),
            "log",
            "--reverse",
            "--no-merges",
            "--format=COMMIT\t%H\t%at",
            "--numstat",
            rev_range,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise PushWorkloadError(
            f"git log trace extraction failed for {rev_range!r}: {proc.stderr.strip()}"
        )

    raw_commits: list[tuple[str, int, int, int, int, bool]] = []
    cur_sha: str | None = None
    cur_ts = 0
    cur_files = 0
    cur_add = 0
    cur_del = 0
    cur_jsonl = False

    def flush() -> None:
        if cur_sha is not None:
            raw_commits.append(
                (cur_sha, cur_ts, cur_files, cur_add, cur_del, cur_jsonl)
            )

    for line in proc.stdout.splitlines():
        if line.startswith("COMMIT\t"):
            flush()
            parts = line.split("\t")
            if len(parts) != 3:
                raise PushWorkloadError(f"malformed git log line: {line!r}")
            cur_sha = parts[1].strip()
            cur_ts = int(parts[2].strip())
            cur_files = 0
            cur_add = 0
            cur_del = 0
            cur_jsonl = False
        elif line.strip() and cur_sha is not None:
            parts = line.split("\t")
            if len(parts) >= 3:
                add_s, del_s, path_s = parts[0], parts[1], parts[2]
                cur_files += 1
                cur_add += int(add_s) if add_s.isdigit() else 16
                cur_del += int(del_s) if del_s.isdigit() else 0
                if path_s.endswith(".jsonl") or path_s.endswith(".ndjson"):
                    cur_jsonl = True
    flush()

    if not raw_commits:
        raise PushWorkloadError(f"trace range {rev_range!r} produced zero commits")

    entries: list[TraceEntry] = []
    prev_ts: int | None = None
    for sha, ts, files_ch, added, deleted, jsonl in raw_commits:
        if prev_ts is None:
            dt = 1.0
        else:
            # Clamp same-second or clock-skew commits to >= 1.0s and cap outliers at 600s
            # so replay preserves burstiness without multi-hour stalls.
            dt = float(max(1, min(600, ts - prev_ts)))
        prev_ts = ts
        # Estimate source edit bytes deterministically (bounded to 256 B .. 64 KiB
        # for synthetic replay commits so trace payload shapes stay realistic).
        payload_bytes = max(256, min(64 * 1024, (added + deleted) * 48))
        entries.append(
            TraceEntry(
                commit_sha=sha,
                timestamp_s=ts,
                inter_arrival_s=dt,
                files_changed=files_ch,
                added_lines=added,
                deleted_lines=deleted,
                payload_bytes=payload_bytes,
                touches_jsonl=jsonl,
            )
        )
    return entries


# ---------------------------------------------------------------------------
# Thread-safe pacing rate limiter (supports constant and trace-weighted spacing)
# ---------------------------------------------------------------------------


class PacingRateLimiter:
    """Thread-safe monotonic arrival scheduler for N concurrent agent workers."""

    def __init__(
        self,
        offered_per_min: float,
        weights: Sequence[float] | None = None,
        expected_slots: int | None = None,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if offered_per_min <= 0.0:
            raise ValueError(f"offered_per_min must be > 0, got {offered_per_min}")
        self._offered_per_min = float(offered_per_min)
        self._base_interval_s = 60.0 / self._offered_per_min
        if weights:
            pos = [max(0.05, float(w)) for w in weights]
            if expected_slots is not None and expected_slots >= 2:
                # Clamp extreme idle gaps relative to median so burstiness is
                # preserved without starving a step's hold window, then normalize
                # across the step's expected slot slice so mean offered rate matches.
                ordered = sorted(pos)
                med = ordered[len(ordered) // 2]
                lo, hi = max(0.05, med * 0.25), max(0.05, med * 4.0)
                clamped = [min(hi, max(lo, w)) for w in pos]
                step_slice = [clamped[i % len(clamped)] for i in range(expected_slots)]
                mean_w = sum(step_slice) / len(step_slice)
                self._ratios = [w / mean_w for w in step_slice]
            else:
                mean_w = sum(pos) / len(pos)
                self._ratios = [w / mean_w for w in pos]
        else:
            self._ratios = [1.0]
        self._clock = clock_fn
        self._sleep = sleep_fn
        self._lock = threading.Lock()
        self._next_at: float | None = None
        self._index = 0
        self._stopped = threading.Event()

    def stop(self) -> None:
        self._stopped.set()

    def stopped(self) -> bool:
        return self._stopped.is_set()

    def acquire(self, deadline: float) -> tuple[bool, int]:
        """Reserve the next arrival slot before `deadline`.

        Returns `(acquired, slot_index)`. Returns `(False, -1)` once `deadline`
        passes or `stop()` is called.
        """
        with self._lock:
            if self._stopped.is_set():
                return False, -1
            now = self._clock()
            if now >= deadline:
                return False, -1
            if self._next_at is None:
                scheduled = now
            else:
                scheduled = max(now, self._next_at)
            if scheduled >= deadline:
                return False, -1
            slot = self._index
            ratio = self._ratios[slot % len(self._ratios)]
            self._index += 1
            self._next_at = scheduled + (self._base_interval_s * ratio)

        while not self._stopped.is_set():
            now = self._clock()
            remaining = scheduled - now
            if remaining <= 0.0:
                return (not self._stopped.is_set()), slot
            if now >= deadline:
                return False, -1
            self._sleep(min(remaining, 0.25))
        return False, -1


# ---------------------------------------------------------------------------
# Outcome classifier (unit-tested in pairs on recorded git stderr + HTTP traces)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ClassifiedOutcome:
    outcome: str
    refusal_cause: str | None
    http_status: int | None
    retry_after_secs: int | None
    wire_bytes_out: int


_HTTP_STATUS_RE = re.compile(r"(?im)(?:^<\s*|\b)HTTP/(?:1\.[01]|2(?:\.0)?)\s+(\d{3})\b")
_CURL_ERROR_STATUS_RE = re.compile(
    r"(?i)(?:returned error:|HTTP)\s+(\d{3})\b"
)
_RETRY_AFTER_RE = re.compile(
    r"(?im)(?:^|<=\s*Recv header:\s*|<\s*)retry-after\s*:\s*([^\r\n]+)$"
)
_CONTENT_LENGTH_OUT_RE = re.compile(
    r"(?im)(?:^|=>\s*Send header:\s*|>\s*)content-length\s*:\s*(\d+)\b"
)
_GIT_PROGRESS_BYTES_RE = re.compile(
    r"(?i)writing objects:\s*100%.*?,\s*([0-9]+(?:\.[0-9]+)?)\s*(bytes|KiB|MiB|GiB)\b"
)


def _parse_http_status(text: str) -> int | None:
    statuses = [int(m.group(1)) for m in _HTTP_STATUS_RE.finditer(text)]
    non_100 = [code for code in statuses if code >= 200]
    if non_100:
        return non_100[-1]
    err_matches = [int(m.group(1)) for m in _CURL_ERROR_STATUS_RE.finditer(text)]
    if err_matches:
        return err_matches[-1]
    return None


def _parse_retry_after(text: str) -> int | None:
    matches = list(_RETRY_AFTER_RE.finditer(text))
    if not matches:
        return None
    raw = matches[-1].group(1).strip()
    if raw.isdigit():
        return int(raw)
    return 0


def _parse_wire_bytes_out(text: str) -> int:
    # Sum outgoing POST Content-Length headers from GIT_TRACE_CURL (receive-pack upload)
    lengths = [int(m.group(1)) for m in _CONTENT_LENGTH_OUT_RE.finditer(text)]
    if lengths:
        return sum(lengths)
    # Fallback: parse `Writing objects: 100% (...), X.XX KiB` from git progress stderr
    m = _GIT_PROGRESS_BYTES_RE.search(text)
    if m:
        val = float(m.group(1))
        unit = m.group(2).lower()
        mult = {"bytes": 1, "kib": 1024, "mib": 1024 * 1024, "gib": 1024**3}[unit]
        return int(round(val * mult))
    return 0


def classify_push_outcome(
    returncode: int,
    stderr_text: str,
    curl_trace_text: str = "",
) -> ClassifiedOutcome:
    """Classify a stock `git push` execution into the closed outcome taxonomy."""
    combined = f"{stderr_text}\n{curl_trace_text}"
    lower = combined.lower()
    http_status = _parse_http_status(combined)
    retry_after = _parse_retry_after(combined)
    wire_bytes = _parse_wire_bytes_out(combined)

    if returncode == 0:
        return ClassifiedOutcome(
            outcome="accepted",
            refusal_cause=None,
            http_status=http_status if http_status is not None else 200,
            retry_after_secs=None,
            wire_bytes_out=wire_bytes,
        )

    # 1. Throttling / rate limiting (429, 503 with Retry-After, explicit throttle text)
    if http_status == 429:
        return ClassifiedOutcome(
            outcome="throttled",
            refusal_cause="http_429_rate_limited",
            http_status=429,
            retry_after_secs=retry_after,
            wire_bytes_out=wire_bytes,
        )
    if http_status == 503 and retry_after is not None:
        return ClassifiedOutcome(
            outcome="throttled",
            refusal_cause="http_503_retry_after",
            http_status=503,
            retry_after_secs=retry_after,
            wire_bytes_out=wire_bytes,
        )
    if retry_after is not None and (http_status is None or http_status >= 400):
        cause = f"http_{http_status}_retry_after" if http_status is not None else "retry_after_header"
        return ClassifiedOutcome(
            outcome="throttled",
            refusal_cause=cause,
            http_status=http_status,
            retry_after_secs=retry_after,
            wire_bytes_out=wire_bytes,
        )
    if any(
        needle in lower
        for needle in (
            "secondary rate limit",
            "api rate limit exceeded",
            "too many requests",
            "rate limit exceeded",
            "throttled",
        )
    ):
        return ClassifiedOutcome(
            outcome="throttled",
            refusal_cause="remote_rate_limited",
            http_status=http_status,
            retry_after_secs=retry_after,
            wire_bytes_out=wire_bytes,
        )

    # 2. Typed capacity / server / policy refusals (checked BEFORE non-fast-forward
    #    because a failed push to fg can print `[remote rejected]` alongside a typed cause).
    typed_patterns: tuple[tuple[str, str], ...] = (
        ("writer gate", "writer_gate_busy"),
        ("max-in-flight", "max_in_flight_refused"),
        ("in-flight", "max_in_flight_refused"),
        ("capacity", "capacity_refused"),
        ("quota", "quota_exceeded"),
        ("budget", "budget_exhausted"),
        ("deadline", "deadline_exceeded"),
        ("authority", "authority_refused"),
        ("pack limit", "pack_limit_refused"),
        ("exceeds limit", "size_limit_refused"),
        ("repository read unavailable", "service_unavailable"),
        ("retry the push", "service_unavailable"),
        ("trusted-proxy request refused", "proxy_refused"),
        ("cross-site request refused", "cross_site_refused"),
    )
    for needle, cause in typed_patterns:
        if needle in lower:
            return ClassifiedOutcome(
                outcome="refused_typed",
                refusal_cause=cause,
                http_status=http_status,
                retry_after_secs=retry_after,
                wire_bytes_out=wire_bytes,
            )

    # 3. Non-fast-forward rejection (normal optimistic-concurrency branch contention)
    is_nff = any(
        needle in lower
        for needle in (
            "(non-fast-forward)",
            "(fetch first)",
            "updates were rejected because the tip of your current branch is behind",
            "updates were rejected because the remote contains work",
            "cannot lock ref",
            "stale info",
        )
    )
    if is_nff and (http_status is None or http_status < 400):
        return ClassifiedOutcome(
            outcome="rejected_non_fast_forward",
            refusal_cause="non_fast_forward",
            http_status=http_status if http_status is not None else 200,
            retry_after_secs=None,
            wire_bytes_out=wire_bytes,
        )

    # 4. Remaining HTTP 4xx / 5xx typed status refusals
    if http_status is not None and http_status >= 400:
        status_causes = {
            400: "http_400_bad_request",
            401: "http_401_unauthorized",
            403: "http_403_forbidden",
            404: "http_404_not_found",
            409: "http_409_conflict",
            413: "http_413_payload_too_large",
            500: "http_500_internal_error",
            502: "http_502_bad_gateway",
            503: "http_503_service_unavailable",
            504: "http_504_gateway_timeout",
        }
        return ClassifiedOutcome(
            outcome="refused_typed",
            refusal_cause=status_causes.get(http_status, f"http_{http_status}_refused"),
            http_status=http_status,
            retry_after_secs=retry_after,
            wire_bytes_out=wire_bytes,
        )

    if "[remote rejected]" in lower:
        return ClassifiedOutcome(
            outcome="refused_typed",
            refusal_cause="remote_rejected",
            http_status=http_status,
            retry_after_secs=retry_after,
            wire_bytes_out=wire_bytes,
        )

    # 5. Transport / socket / curl errors
    if "connection refused" in lower:
        cause = "connection_refused"
    elif "connection reset" in lower or "recv failure" in lower:
        cause = "connection_reset"
    elif "timed out" in lower or "timeout" in lower:
        cause = "transport_timeout"
    elif "hung up unexpectedly" in lower or "unexpected eof" in lower:
        cause = "unexpected_eof"
    else:
        cause = "transport_error"
    return ClassifiedOutcome(
        outcome="transport_error",
        refusal_cause=cause,
        http_status=http_status,
        retry_after_secs=retry_after,
        wire_bytes_out=wire_bytes,
    )


# ---------------------------------------------------------------------------
# Deterministic nearest-rank percentiles (matches crates/fgit-benchmark)
# ---------------------------------------------------------------------------


def percentile_nearest_rank(values: Sequence[int], percentile: int) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    count = len(ordered)
    rank = max(1, min(count, (percentile * count + 99) // 100))
    return ordered[rank - 1]


def compute_tails_ns(latencies_ns: Sequence[int]) -> dict[str, int]:
    if not latencies_ns:
        return {"mean_ns": 0, "p50_ns": 0, "p95_ns": 0, "p99_ns": 0}
    total = sum(latencies_ns)
    return {
        "mean_ns": total // len(latencies_ns),
        "p50_ns": percentile_nearest_rank(latencies_ns, 50),
        "p95_ns": percentile_nearest_rank(latencies_ns, 95),
        "p99_ns": percentile_nearest_rank(latencies_ns, 99),
    }


# ---------------------------------------------------------------------------
# Subprocess & fg loopback lifecycle helpers
# ---------------------------------------------------------------------------


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_private_file(path: Path, text: str) -> None:
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}"
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "GIT_AUTHOR_NAME": "Bench Agent",
        "GIT_AUTHOR_EMAIL": "bench@example.invalid",
        "GIT_COMMITTER_NAME": "Bench Agent",
        "GIT_COMMITTER_EMAIL": "bench@example.invalid",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "LC_ALL": "C",
    }
    if "GIT_EXEC_PATH" in os.environ:
        env["GIT_EXEC_PATH"] = os.environ["GIT_EXEC_PATH"]
    if extra:
        env.update(extra)
    return env


def _seed_source_repo(seed_dir: Path, agents: int, ledger_lines: int, git_bin: str) -> str:
    seed_dir.mkdir(parents=True, exist_ok=True)
    env = _git_env()
    subprocess.run(
        [git_bin, "init", "-b", "main", str(seed_dir)],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    src_dir = seed_dir / "src"
    data_dir = seed_dir / "data"
    src_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    for i in range(agents):
        (src_dir / f"agent_{i:02d}.rs").write_text(
            f"// Seed module for agent {i:02d}\npub const AGENT_{i:02d}_REV: u64 = 0;\n",
            encoding="utf-8",
        )
    # One large tracked JSONL file mirroring .beads/issues.jsonl shape
    rows = []
    for idx in range(ledger_lines):
        rows.append(
            json.dumps(
                {
                    "id": f"item-{idx:05d}",
                    "status": "open" if idx % 3 else "closed",
                    "owner": f"agent-{idx % max(1, agents):02d}",
                    "notes": f"seeded ledger payload row {idx:05d} " + ("x" * 96),
                },
                separators=(",", ":"),
            )
        )
    (data_dir / "ledger.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")
    subprocess.run([git_bin, "-C", str(seed_dir), "add", "."], check=True, env=env)
    subprocess.run(
        [git_bin, "-C", str(seed_dir), "-c", "commit.gpgsign=false", "commit", "-qm", "seed workload"],
        check=True,
        env=env,
    )
    return subprocess.check_output(
        [git_bin, "-C", str(seed_dir), "rev-parse", "HEAD"],
        text=True,
        env=env,
    ).strip()


class LoopbackFgServer:
    """Manages one clean `fg serve-http` loopback instance with stop-file drain."""

    def __init__(
        self,
        fg_bin: str,
        work_dir: Path,
        seed_dir: Path,
        agents: int,
        principal_mode: str,
        max_in_flight: int,
        session_timeout_secs: int,
    ) -> None:
        self.fg_bin = fg_bin
        self.work_dir = work_dir
        self.storage_root = work_dir / "fg-storage"
        self.storage_root.mkdir(parents=True, mode=0o700)
        self.stop_file = work_dir / "fg.stop"
        self.principal_mode = principal_mode
        seed_nonce = f"push-bench-{os.getpid()}-{time.time_ns()}"
        self.creds_file = work_dir / "creds.txt"
        self.proc: subprocess.Popen[str] | None = None
        self.url: str = ""
        self.incarnation: str = ""
        self.drained: bool = False
        self.stdout_tail: str = ""
        self.stderr_tail: str = ""

        subprocess.run(
            [fg_bin, "init", str(self.storage_root), TENANT_ID, REPO_ID, "sha1"],
            check=True,
            capture_output=True,
            text=True,
        )
        imp = subprocess.run(
            [
                fg_bin,
                "import",
                str(self.storage_root),
                TENANT_ID,
                REPO_ID,
                PRINCIPAL_ID,
                "seed-push-bench",
                str(seed_dir),
                "--json",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        self.incarnation = json.loads(imp.stdout.strip())["repository_incarnation_id"]
        lines = [
            f"frankengit-http-credentials-v1 {TENANT_ID} {REPO_ID} {self.incarnation}"
        ]
        if principal_mode == "per-agent":
            self.agent_tokens: list[str] = []
            for idx in range(agents):
                tok = hashlib.sha256(f"{seed_nonce}-agent-{idx}".encode()).hexdigest()
                # Distinct valid 32-hex PrincipalId per agent (0x3300.. + idx)
                pid = f"{0x3300_0000_0000_0000_0000_0000_0000_0000 + idx + 1:032x}"
                self.agent_tokens.append(tok)
                lines.append(f"{_sha256_hex(tok.encode('utf-8'))} {pid} read,receive")
            self.token = self.agent_tokens[0]
        else:
            tok = hashlib.sha256(f"{seed_nonce}-shared".encode()).hexdigest()
            self.token = tok
            self.agent_tokens = [tok for _ in range(agents)]
            lines.append(f"{_sha256_hex(tok.encode('utf-8'))} {PRINCIPAL_ID} read,receive")
        _write_private_file(self.creds_file, "\n".join(lines) + "\n")
        self.max_in_flight = max_in_flight
        self.session_timeout_secs = session_timeout_secs

    def start(self) -> str:
        self.proc = subprocess.Popen(
            [
                self.fg_bin,
                "serve-http",
                str(self.storage_root),
                TENANT_ID,
                REPO_ID,
                "127.0.0.1:0",
                "--trusted-local",
                "--credentials-file",
                str(self.creds_file),
                "--allow-receive",
                "--continuous",
                "--stop-file",
                str(self.stop_file),
                "--max-in-flight",
                str(self.max_in_flight),
                "--session-timeout-secs",
                str(self.session_timeout_secs),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready_url: str | None = None
        deadline = time.monotonic() + 30.0
        assert self.proc.stdout is not None
        while time.monotonic() < deadline:
            readable, _, _ = select.select([self.proc.stdout], [], [], 0.2)
            if readable:
                line = self.proc.stdout.readline()
                if line and "smart_http_listening" in line:
                    ready_url = json.loads(line)["url"]
                    break
            if self.proc.poll() is not None:
                break
        if ready_url is None:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise PushWorkloadError(
                f"fg serve-http failed to start (rc={self.proc.poll()}): "
                f"{redact_secrets(err, self.agent_tokens)}"
            )
        self.url = ready_url
        return ready_url

    def stop(self) -> None:
        if self.proc is None:
            return
        self.stop_file.write_text("stop\n", encoding="utf-8")
        try:
            stdout, stderr = self.proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            stdout, stderr = self.proc.communicate(timeout=10)
        self.stdout_tail = redact_secrets(stdout[-4096:], self.agent_tokens)
        self.stderr_tail = redact_secrets(stderr[-4096:], self.agent_tokens)
        self.drained = (self.proc.returncode == 0) and ("smart_http_drained" in stdout)


# ---------------------------------------------------------------------------
# Agent clone operations & step execution
# ---------------------------------------------------------------------------


def _auth_git_args(token: str | None) -> list[str]:
    if not token:
        return []
    return ["-c", f"http.extraHeader=Authorization: Bearer {token}"]


def _clone_agent_repo(
    target_url: str,
    clone_dir: Path,
    token: str | None,
    git_bin: str,
) -> None:
    env = _git_env()
    cmd = [git_bin, *_auth_git_args(token), "clone", "-q", target_url, str(clone_dir)]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    if proc.returncode != 0:
        raise PushWorkloadError(
            f"agent clone failed: {redact_secrets(proc.stderr, [token or ''])}"
        )


def _apply_agent_edit(
    clone_dir: Path,
    agent_id: int,
    seq: int,
    step_index: int,
    payload_bytes: int,
    git_bin: str,
) -> tuple[str, str]:
    """Make one small source edit and append one row to data/ledger.jsonl."""
    env = _git_env()
    src_file = clone_dir / "src" / f"agent_{agent_id:02d}.rs"
    src_file.parent.mkdir(parents=True, exist_ok=True)
    pad_len = max(32, min(4096, payload_bytes))
    pad = f"s{step_index}_a{agent_id:02d}_q{seq:05d}_" + ("a" * pad_len)
    src_file.write_text(
        f"// Updated by agent {agent_id:02d} step {step_index} seq {seq}\n"
        f"pub const AGENT_{agent_id:02d}_REV: u64 = {seq};\n"
        f"pub const PAYLOAD: &str = \"{pad[:256]}\";\n",
        encoding="utf-8",
    )
    ledger_line = json.dumps(
        {
            "id": f"step{step_index}-a{agent_id:02d}-q{seq:05d}",
            "agent": agent_id,
            "step": step_index,
            "seq": seq,
            "payload": pad[: min(512, pad_len)],
        },
        separators=(",", ":"),
    )
    ledger_file = clone_dir / "data" / "ledger.jsonl"
    ledger_file.parent.mkdir(parents=True, exist_ok=True)
    with ledger_file.open("a", encoding="utf-8") as fh:
        fh.write(ledger_line + "\n")
    subprocess.run(
        [git_bin, "-C", str(clone_dir), "add", str(src_file), str(ledger_file)],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            git_bin,
            "-C",
            str(clone_dir),
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            f"agent-{agent_id:02d} step-{step_index} seq-{seq}",
        ],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    tip = subprocess.check_output(
        [git_bin, "-C", str(clone_dir), "rev-parse", "HEAD"],
        text=True,
        env=env,
    ).strip()
    return tip, ledger_line


def _rebase_onto_origin_main(
    clone_dir: Path,
    token: str | None,
    ledger_line: str,
    git_bin: str,
) -> tuple[bool, str]:
    """Fetch origin/main and rebase current branch; resolve append-only ledger conflicts."""
    env = _git_env()
    fetch = subprocess.run(
        [git_bin, "-C", str(clone_dir), *_auth_git_args(token), "fetch", "-q", "origin", "main"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if fetch.returncode != 0:
        return False, ""
    rebase = subprocess.run(
        [git_bin, "-C", str(clone_dir), "-c", "commit.gpgsign=false", "rebase", "origin/main"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if rebase.returncode != 0:
        # Handle deterministic union-append conflict on data/ledger.jsonl
        ledger_rel = "data/ledger.jsonl"
        unmerged = subprocess.run(
            [git_bin, "-C", str(clone_dir), "diff", "--name-only", "--diff-filter=U"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        ).stdout.splitlines()
        if unmerged == [ledger_rel]:
            ours = subprocess.check_output(
                [git_bin, "-C", str(clone_dir), "show", f":2:{ledger_rel}"],
                text=True,
                env=env,
            )
            if not ours.endswith("\n"):
                ours += "\n"
            (clone_dir / ledger_rel).write_text(ours + ledger_line + "\n", encoding="utf-8")
            subprocess.run(
                [git_bin, "-C", str(clone_dir), "add", ledger_rel],
                check=True,
                env=env,
            )
            cont = subprocess.run(
                [
                    git_bin,
                    "-C",
                    str(clone_dir),
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.editor=true",
                    "rebase",
                    "--continue",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            if cont.returncode != 0:
                subprocess.run(
                    [git_bin, "-C", str(clone_dir), "rebase", "--abort"],
                    capture_output=True,
                    env=env,
                    check=False,
                )
                return False, ""
        else:
            subprocess.run(
                [git_bin, "-C", str(clone_dir), "rebase", "--abort"],
                capture_output=True,
                env=env,
                check=False,
            )
            return False, ""
    tip = subprocess.check_output(
        [git_bin, "-C", str(clone_dir), "rev-parse", "HEAD"],
        text=True,
        env=env,
    ).strip()
    return True, tip


def _run_git_push(
    clone_dir: Path,
    refspec: str,
    token: str | None,
    git_bin: str,
    timeout_s: float = 60.0,
) -> tuple[int, str, float]:
    """Execute one real stock `git push` with curl header tracing and strict redaction."""
    env = _git_env(
        {
            "GIT_TRACE_CURL": "1",
            "GIT_TRACE_CURL_NO_DATA": "1",
        }
    )
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [
                git_bin,
                "-C",
                str(clone_dir),
                *_auth_git_args(token),
                "push",
                "--progress",
                "origin",
                refspec,
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout_s,
            check=False,
        )
        elapsed_s = time.monotonic() - t0
        redacted_stderr = redact_secrets(proc.stderr, [token or ""])
        return proc.returncode, redacted_stderr, elapsed_s
    except subprocess.TimeoutExpired:
        elapsed_s = time.monotonic() - t0
        return 124, "push timed out", elapsed_s


def verify_target_oracle(
    target_url: str,
    token: str | None,
    expected_branch_tips: dict[str, str],
    work_dir: Path,
    git_bin: str,
) -> dict[str, object]:
    """Verify via stock `git ls-remote`, `git clone`, and `git fsck --full --strict`."""
    env = _git_env()
    ls_proc = subprocess.run(
        [git_bin, *_auth_git_args(token), "ls-remote", target_url],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if ls_proc.returncode != 0:
        raise PushWorkloadError(
            f"oracle ls-remote failed: {redact_secrets(ls_proc.stderr, [token or ''])}"
        )
    remote_refs: dict[str, str] = {}
    for line in ls_proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 2:
            remote_refs[parts[1].strip()] = parts[0].strip()

    mismatches: list[str] = []
    for ref, tip in expected_branch_tips.items():
        if ref == "refs/heads/main":
            # main may advance from concurrent agents; checked via ancestry below
            if ref not in remote_refs:
                mismatches.append(f"missing {ref}")
        elif remote_refs.get(ref) != tip:
            mismatches.append(
                f"{ref}: expected {tip}, remote has {remote_refs.get(ref)}"
            )

    verify_clone = work_dir / "oracle-clone"
    clone_proc = subprocess.run(
        [git_bin, *_auth_git_args(token), "clone", "--mirror", "-q", target_url, str(verify_clone)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if clone_proc.returncode != 0:
        raise PushWorkloadError(
            f"oracle clone --mirror failed: {redact_secrets(clone_proc.stderr, [token or ''])}"
        )
    fsck_proc = subprocess.run(
        [git_bin, "-C", str(verify_clone), "fsck", "--full", "--strict"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if fsck_proc.returncode != 0:
        raise PushWorkloadError(
            f"oracle git fsck --full --strict failed: {redact_secrets(fsck_proc.stderr, [token or ''])}"
        )
    if mismatches:
        raise PushWorkloadError(f"oracle ref mismatches: {'; '.join(mismatches)}")
    digest = _sha256_hex(
        "\n".join(f"{k}\t{v}" for k, v in sorted(remote_refs.items())).encode("utf-8")
    )
    return {
        "oracle_ok": True,
        "refs_verified": len(remote_refs),
        "expected_branches_checked": len(expected_branch_tips),
        "fsck_strict": "ok",
        "receipt": f"fsck-strict-ok:refs={len(remote_refs)}:sha256={digest[:16]}",
    }


# ---------------------------------------------------------------------------
# Step & pass orchestration
# ---------------------------------------------------------------------------


def analyze_step(
    step_index: int,
    offered_per_min: float,
    step_duration_s: float,
    step_start_s: float,
    attempts: Sequence[dict[str, object]],
    trace_mode: bool = False,
) -> dict[str, object]:
    """Summarize one ramped step, including halves flatness and refusal onset."""
    outcome_counts = {k: 0 for k in OUTCOMES}
    refusal_causes: dict[str, int] = {}
    accepted_lat_ns: list[int] = []
    all_lat_ns: list[int] = []
    first_half_lat_ns: list[int] = []
    second_half_lat_ns: list[int] = []
    bytes_out_total = 0
    retries_total = 0

    mid_s = step_start_s + (step_duration_s / 2.0)
    first_half_accepted = 0
    second_half_accepted = 0
    first_half_attempts = 0
    second_half_attempts = 0

    for rec in attempts:
        out = str(rec["outcome"])
        outcome_counts[out] = outcome_counts.get(out, 0) + 1
        cause = rec.get("refusal_cause")
        if cause:
            refusal_causes[str(cause)] = refusal_causes.get(str(cause), 0) + 1
        lat_ns = int(rec["latency_ns"])
        all_lat_ns.append(lat_ns)
        bytes_out_total += int(rec["bytes_out"])
        retries_total += int(rec["retries"])
        end_s = float(rec["end_monotonic_s"])
        if end_s <= mid_s:
            first_half_attempts += 1
        else:
            second_half_attempts += 1
        if out == "accepted":
            accepted_lat_ns.append(lat_ns)
            if end_s <= mid_s:
                first_half_accepted += 1
                first_half_lat_ns.append(lat_ns)
            else:
                second_half_accepted += 1
                second_half_lat_ns.append(lat_ns)

    mins = max(step_duration_s / 60.0, 1e-6)
    half_mins = mins / 2.0
    accepted_count = outcome_counts["accepted"]
    accepted_per_min = accepted_count / mins
    first_half_rate = first_half_accepted / half_mins
    second_half_rate = second_half_accepted / half_mins

    non_nff_refusals = (
        outcome_counts["throttled"]
        + outcome_counts["refused_typed"]
        + outcome_counts["transport_error"]
    )
    first_p95_ns = percentile_nearest_rank(first_half_lat_ns, 95) if first_half_lat_ns else 0
    second_p95_ns = percentile_nearest_rank(second_half_lat_ns, 95) if second_half_lat_ns else 0
    latency_stable = (
        first_p95_ns == 0
        or second_p95_ns == 0
        or second_p95_ns <= max(first_p95_ns * 3, first_p95_ns + 500_000_000)
    )
    if non_nff_refusals > 0 or accepted_count == 0:
        steady_state_flat = False
    elif trace_mode and accepted_per_min >= (0.85 * offered_per_min) and latency_stable:
        steady_state_flat = True
    elif accepted_count >= 4 and first_half_rate > 0.0:
        steady_state_flat = (second_half_rate >= (0.65 * first_half_rate)) and latency_stable
    else:
        steady_state_flat = latency_stable

    tails = compute_tails_ns(accepted_lat_ns if accepted_lat_ns else all_lat_ns)
    return {
        "step": step_index,
        "offered_per_min": round(offered_per_min, 3),
        "actual_duration_s": round(step_duration_s, 3),
        "attempts_total": len(attempts),
        "accepted_count": accepted_count,
        "accepted_per_min": round(accepted_per_min, 3),
        "first_half_accepted_per_min": round(first_half_rate, 3),
        "second_half_accepted_per_min": round(second_half_rate, 3),
        "first_half_attempts": first_half_attempts,
        "second_half_attempts": second_half_attempts,
        "steady_state_flat": steady_state_flat,
        "non_nff_refusals": non_nff_refusals,
        "throttled_count": outcome_counts["throttled"],
        "p50_ms": round(tails["p50_ns"] / 1_000_000.0, 3),
        "p95_ms": round(tails["p95_ns"] / 1_000_000.0, 3),
        "p99_ms": round(tails["p99_ns"] / 1_000_000.0, 3),
        "tails_ns": tails,
        "outcome_counts": outcome_counts,
        "refusal_causes": refusal_causes,
        "bytes_out_total": bytes_out_total,
        "retries_total": retries_total,
    }


def run_pass(
    variant: str,
    sha: str,
    target_url: str,
    token: str | None,
    work_dir: Path,
    agents: int,
    steps: Sequence[float],
    step_seconds: float,
    main_every: int,
    max_retries: int,
    trace: Sequence[TraceEntry] | None,
    stop_on_throttle: bool,
    git_bin: str,
    agent_tokens: Sequence[str | None] | None = None,
    log_sink: Callable[[dict[str, object]], None] | None = None,
) -> dict[str, object]:
    """Execute one complete multi-step push pass (`baseline` or `aa_control`)."""
    safe_target = sanitize_url(target_url)
    tokens_by_agent: list[str | None] = (
        list(agent_tokens) if agent_tokens is not None else [token for _ in range(agents)]
    )
    clones: list[Path] = []
    for i in range(agents):
        cdir = work_dir / f"agent-{i:02d}"
        _clone_agent_repo(target_url, cdir, tokens_by_agent[i], git_bin)
        clones.append(cdir)

    pass_start = time.monotonic()
    all_samples: list[dict[str, object]] = []
    step_summaries: list[dict[str, object]] = []
    expected_branch_tips: dict[str, str] = {}
    tips_lock = threading.Lock()
    agent_seqs = [0 for _ in range(agents)]
    trace_weights = [t.inter_arrival_s for t in trace] if trace else None
    throttled_stop = False

    for step_idx, offered_per_min in enumerate(steps, start=1):
        if throttled_stop:
            break
        expected_slots = max(2, int(round((offered_per_min * step_seconds) / 60.0)))
        limiter = PacingRateLimiter(
            offered_per_min,
            weights=trace_weights,
            expected_slots=expected_slots,
        )
        step_start = time.monotonic()
        step_deadline = step_start + step_seconds
        step_attempts: list[dict[str, object]] = []
        attempts_lock = threading.Lock()

        def worker(agent_id: int) -> None:
            nonlocal throttled_stop
            clone_dir = clones[agent_id]
            agent_token = tokens_by_agent[agent_id]
            while True:
                acquired, slot = limiter.acquire(step_deadline)
                if not acquired:
                    break
                agent_seqs[agent_id] += 1
                seq = agent_seqs[agent_id]
                payload_bytes = (
                    trace[slot % len(trace)].payload_bytes if trace else 512
                )
                push_to_main = (main_every > 0) and (seq % main_every == 0)
                target_ref = (
                    "refs/heads/main"
                    if push_to_main
                    else f"refs/heads/agent/{agent_id:02d}"
                )
                ref_kind = "main" if push_to_main else "agent_branch"

                # Keep agent's local branch synced before making its commit
                if push_to_main:
                    subprocess.run(
                        [
                            git_bin,
                            "-C",
                            str(clone_dir),
                            *_auth_git_args(agent_token),
                            "fetch",
                            "-q",
                            "origin",
                            "main",
                        ],
                        capture_output=True,
                        env=_git_env(),
                        check=False,
                    )
                    subprocess.run(
                        [
                            git_bin,
                            "-C",
                            str(clone_dir),
                            "checkout",
                            "-q",
                            "-B",
                            f"work-main-{agent_id:02d}",
                            "origin/main",
                        ],
                        capture_output=True,
                        env=_git_env(),
                        check=False,
                    )
                else:
                    branch = f"agent-{agent_id:02d}"
                    exists = subprocess.run(
                        [git_bin, "-C", str(clone_dir), "rev-parse", "--verify", branch],
                        capture_output=True,
                        env=_git_env(),
                        check=False,
                    ).returncode == 0
                    if exists:
                        subprocess.run(
                            [git_bin, "-C", str(clone_dir), "checkout", "-q", branch],
                            capture_output=True,
                            env=_git_env(),
                            check=False,
                        )
                    else:
                        subprocess.run(
                            [git_bin, "-C", str(clone_dir), "checkout", "-q", "-b", branch],
                            capture_output=True,
                            env=_git_env(),
                            check=False,
                        )

                tip, ledger_line = _apply_agent_edit(
                    clone_dir, agent_id, seq, step_idx, payload_bytes, git_bin
                )
                if stop_on_throttle and limiter.stopped():
                    break

                retries = 0
                while True:
                    t_start = time.monotonic()
                    rc, stderr_out, dur_s = _run_git_push(
                        clone_dir,
                        f"HEAD:{target_ref}",
                        agent_token,
                        git_bin,
                    )
                    t_end = time.monotonic()
                    classified = classify_push_outcome(rc, stderr_out)
                    lat_ns = max(1, int(dur_s * 1_000_000_000))
                    lat_ms = round(dur_s * 1000.0, 3)
                    elapsed_ms = round((t_end - pass_start) * 1000.0, 3)

                    rec: dict[str, object] = {
                        "variant": variant,
                        "sha": sha,
                        "target": safe_target,
                        "step": step_idx,
                        "agents": agents,
                        "agent_id": agent_id,
                        "ref_kind": ref_kind,
                        "offered_per_min": round(offered_per_min, 3),
                        "accepted_per_min": None,
                        "outcome": classified.outcome,
                        "refusal_cause": classified.refusal_cause,
                        "http_status": classified.http_status,
                        "retry_after_secs": classified.retry_after_secs,
                        "latency_ms": lat_ms,
                        "latency_ns": lat_ns,
                        "bytes_out": classified.wire_bytes_out,
                        "retries": retries,
                        "elapsed_ms": elapsed_ms,
                        "start_monotonic_s": t_start,
                        "end_monotonic_s": t_end,
                    }
                    with attempts_lock:
                        step_attempts.append(rec)
                    if classified.outcome == "accepted":
                        with tips_lock:
                            expected_branch_tips[target_ref] = tip
                        break
                    if classified.outcome == "throttled" and stop_on_throttle:
                        throttled_stop = True
                        limiter.stop()
                        break
                    if (
                        classified.outcome == "rejected_non_fast_forward"
                        and push_to_main
                        and retries < max_retries
                        and time.monotonic() < step_deadline
                        and not limiter.stopped()
                    ):
                        retries += 1
                        ok, new_tip = _rebase_onto_origin_main(
                            clone_dir, agent_token, ledger_line, git_bin
                        )
                        if not ok:
                            break
                        tip = new_tip
                        continue
                    break

        with ThreadPoolExecutor(max_workers=agents) as pool:
            futs = [pool.submit(worker, i) for i in range(agents)]
            for fut in futs:
                fut.result()

        actual_dur = max(0.001, time.monotonic() - step_start)
        # Use the full scheduled hold window unless --stop-on-throttle ended the
        # step early; avoids inflating accepted/min when the final slot finishes
        # before step_deadline.
        effective_dur = actual_dur if throttled_stop else max(step_seconds, actual_dur)
        summary = analyze_step(
            step_idx,
            offered_per_min,
            effective_dur,
            step_start,
            step_attempts,
            trace_mode=trace is not None,
        )
        step_summaries.append(summary)

        # Backfill step accepted_per_min onto each attempt log line for uniform log schema
        step_acc_rate = summary["accepted_per_min"]
        for rec in step_attempts:
            rec["accepted_per_min"] = step_acc_rate
            all_samples.append(rec)
            if log_sink is not None:
                log_sink(rec)

    if throttled_stop:
        oracle: dict[str, object] = {
            "oracle_ok": len(expected_branch_tips) == 0,
            "refs_verified": 0,
            "expected_branches_checked": 0,
            "expected_branches_unverified_due_to_throttle": len(expected_branch_tips),
            "fsck_strict": "skipped_after_throttle_stop",
            "receipt": (
                f"throttle-stop:no-post-throttle-requests:accepted={len(expected_branch_tips)}"
            ),
        }
    else:
        oracle = verify_target_oracle(
            target_url, token, expected_branch_tips, work_dir, git_bin
        )

    sustained_steps = [s for s in step_summaries if s["steady_state_flat"]]
    sustained_rate = (
        max(float(s["accepted_per_min"]) for s in sustained_steps)
        if sustained_steps
        else 0.0
    )
    refusal_onset = next(
        (float(s["offered_per_min"]) for s in step_summaries if int(s["non_nff_refusals"]) > 0),
        None,
    )
    throttle_onset = next(
        (float(s["offered_per_min"]) for s in step_summaries if int(s["throttled_count"]) > 0),
        None,
    )
    accepted_lat_ns = [
        int(s["latency_ns"]) for s in all_samples if s["outcome"] == "accepted"
    ]
    all_lat_ns = [int(s["latency_ns"]) for s in all_samples]
    tails_ns = compute_tails_ns(accepted_lat_ns if accepted_lat_ns else all_lat_ns)

    negative_results: list[dict[str, object]] = []
    prev_acc = 0.0
    for s in step_summaries:
        cur_acc = float(s["accepted_per_min"])
        if prev_acc > 0.0 and cur_acc < 0.70 * prev_acc:
            negative_results.append(
                {
                    "kind": "throughput_collapse",
                    "variant": variant,
                    "step": s["step"],
                    "offered_per_min": s["offered_per_min"],
                    "previous_accepted_per_min": prev_acc,
                    "accepted_per_min": cur_acc,
                }
            )
        if int(s["non_nff_refusals"]) > 0:
            negative_results.append(
                {
                    "kind": "non_nff_refusals_observed",
                    "variant": variant,
                    "step": s["step"],
                    "offered_per_min": s["offered_per_min"],
                    "refusal_causes": s["refusal_causes"],
                }
            )
        elif not s["steady_state_flat"]:
            negative_results.append(
                {
                    "kind": "within_step_saturation_collapse",
                    "variant": variant,
                    "step": s["step"],
                    "offered_per_min": s["offered_per_min"],
                    "first_half_accepted_per_min": s["first_half_accepted_per_min"],
                    "second_half_accepted_per_min": s["second_half_accepted_per_min"],
                    "p99_ms": s["p99_ms"],
                }
            )
        if cur_acc > prev_acc:
            prev_acc = cur_acc

    return {
        "variant": variant,
        "samples": all_samples,
        "step_summaries": step_summaries,
        "tails_ns": tails_ns,
        "sustained_accepted_per_min": round(sustained_rate, 3),
        "refusal_onset_offered_per_min": refusal_onset,
        "throttle_onset_offered_per_min": throttle_onset,
        "throttled_stop": throttled_stop,
        "oracle": oracle,
        "negative_results": negative_results,
    }


# ---------------------------------------------------------------------------
# frankengit.benchmark.evidence.v1 NDJSON artifact writer
# ---------------------------------------------------------------------------


def _workspace_fingerprint(
    repo_root: Path,
    sha: str,
    build_profile: str,
    fg_bin_sha256: str | None,
) -> dict[str, object]:
    lock_path = repo_root / "Cargo.lock"
    tc_path = repo_root / "rust-toolchain.toml"
    cargo_lock_sha = (
        _sha256_hex(lock_path.read_bytes()) if lock_path.exists() else "unavailable"
    )
    toolchain = (
        tc_path.read_text(encoding="utf-8").strip() if tc_path.exists() else "unavailable"
    )
    cpu = platform.processor() or platform.machine() or "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    fp: dict[str, object] = {
        "source_revision": sha,
        "source_tree": f"fg_sha256:{fg_bin_sha256}" if fg_bin_sha256 else "external",
        "cargo_lock_sha256": cargo_lock_sha,
        "toolchain": toolchain,
        "operating_system": f"{platform.system().lower()}-{os.name}",
        "cpu": cpu,
        "target": platform.machine(),
        "build_profile": build_profile,
    }
    return fp


def build_evidence_ndjson(
    repo_root: Path,
    sha: str,
    target_label: str,
    build_profile: str,
    fg_bin_sha256: str | None,
    agents: int,
    steps: Sequence[float],
    step_seconds: float,
    trace_range: str | None,
    replay_command: str,
    baseline_pass: dict[str, object],
    aa_pass: dict[str, object] | None,
    server_metadata: dict[str, object],
) -> tuple[str, dict[str, object]]:
    """Render a deterministic `frankengit.benchmark.evidence.v1` NDJSON artifact."""
    fingerprint = _workspace_fingerprint(repo_root, sha, build_profile, fg_bin_sha256)
    workload = {
        "dataset": f"trace:{trace_range}" if trace_range else "synthetic-agent-jsonl-v1",
        "workload": (
            f"multi_agent_push_ramp(agents={agents},steps={list(steps)},"
            f"step_seconds={step_seconds},target={sanitize_url(target_label)})"
        ),
        "thermal_state": "fresh_seed_per_pass",
        "cache_state": "default_fg_loopback_process",
        "commands": [replay_command],
        "environment_allowlist": {"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"},
    }
    admission = {
        "equivalence_obligation": (
            "Every accepted push ref tip matches remote ls-remote and passes "
            "stock git fsck --full --strict on a full mirror clone"
        ),
        "oracle_name": "stock_git_ls_remote_and_fsck_strict",
        "replay_command": replay_command,
        "rollback_artifact": "benchmark-only measurement; no engine code changed",
        "hypothesis": (
            "Measure sustained accepted pushes per minute, p50/p99 latency, and "
            "refusal/throttle onset of fg serve-http under concurrent multi-agent pushes"
        ),
    }

    lines: list[str] = []
    begin_rec = {
        "schema": ARTIFACT_SCHEMA,
        "schema_version": ARTIFACT_SCHEMA_VERSION,
        "kind": "begin",
        "fingerprint": fingerprint,
        "workload": workload,
        "admission": admission,
        "push_benchmark_config": {
            "agents": agents,
            "steps_offered_per_min": [round(s, 3) for s in steps],
            "step_seconds": step_seconds,
            "target": sanitize_url(target_label),
            "trace_range": trace_range,
            "server": server_metadata,
        },
    }
    lines.append(json.dumps(begin_rec, separators=(",", ":"), sort_keys=True))

    passes = [baseline_pass] + ([aa_pass] if aa_pass is not None else [])
    for p in passes:
        oracle_receipt = str(p["oracle"]["receipt"])  # type: ignore[index]
        for idx, rec in enumerate(p["samples"]):  # type: ignore[arg-type]
            decisions = 1 if rec["outcome"] == "accepted" else 0
            cas_attempts = 1 if rec["outcome"] in ("accepted", "rejected_non_fast_forward") else 0
            sample_obj = {
                "schema": ARTIFACT_SCHEMA,
                "schema_version": ARTIFACT_SCHEMA_VERSION,
                "kind": "sample",
                "variant": rec["variant"],
                "sample_index": idx,
                "metrics": {
                    "latency_ns": rec["latency_ns"],
                    "cpu_ns": 0,
                    "memory_bytes": 0,
                    "object_requests": 1,
                    "object_request_bytes": rec["bytes_out"],
                    "egress_bytes": 0,
                    "wire_pack_bytes": rec["bytes_out"],
                    "decisions": decisions,
                    "cas_attempts": cas_attempts,
                    "decisions_per_cas_ppm": (
                        1_000_000 if decisions == 1 and cas_attempts == 1 else (0 if cas_attempts else None)
                    ),
                    "storage": {
                        "canonical_bytes": 0,
                        "repair_bytes": 0,
                        "replica_bytes": 0,
                        "retained_derived_bytes": 0,
                        "logical_reachable_git_bytes": 0,
                        "amplification_ppm": None,
                    },
                },
                "oracle": oracle_receipt,
                # Required zy8q.54 push-benchmark structured log fields
                "sha": rec["sha"],
                "target": rec["target"],
                "step": rec["step"],
                "agents": rec["agents"],
                "offered_per_min": rec["offered_per_min"],
                "accepted_per_min": rec["accepted_per_min"],
                "outcome": rec["outcome"],
                "refusal_cause": rec["refusal_cause"],
                "http_status": rec["http_status"],
                "retry_after_secs": rec["retry_after_secs"],
                "latency_ms": rec["latency_ms"],
                "bytes_out": rec["bytes_out"],
                "retries": rec["retries"],
                "elapsed_ms": rec["elapsed_ms"],
                "ref_kind": rec["ref_kind"],
            }
            lines.append(json.dumps(sample_obj, separators=(",", ":"), sort_keys=True))

        for step_sum in p["step_summaries"]:  # type: ignore[arg-type]
            lines.append(
                json.dumps(
                    {
                        "schema": ARTIFACT_SCHEMA,
                        "schema_version": ARTIFACT_SCHEMA_VERSION,
                        "kind": "step_summary",
                        "variant": p["variant"],
                        **step_sum,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                )
            )

    b_tails = baseline_pass["tails_ns"]
    aa_tails = aa_pass["tails_ns"] if aa_pass is not None else b_tails
    b_rate = float(baseline_pass["sustained_accepted_per_min"])
    aa_rate = (
        float(aa_pass["sustained_accepted_per_min"]) if aa_pass is not None else b_rate
    )
    rate_diff = abs(b_rate - aa_rate)
    rate_denom = max(b_rate, aa_rate, 1e-6)
    rate_diff_pct = round((rate_diff / rate_denom) * 100.0, 2) if max(b_rate, aa_rate) > 0 else 0.0

    aa_noise = {
        "p95_noise_ns": abs(int(b_tails["p95_ns"]) - int(aa_tails["p95_ns"])),  # type: ignore[index]
        "p99_noise_ns": abs(int(b_tails["p99_ns"]) - int(aa_tails["p99_ns"])),  # type: ignore[index]
        "sustained_rate_diff_per_min": round(rate_diff, 3),
        "sustained_rate_diff_pct": rate_diff_pct,
    }
    negative_results = list(baseline_pass["negative_results"])  # type: ignore[arg-type]
    if aa_pass is not None:
        negative_results.extend(aa_pass["negative_results"])  # type: ignore[arg-type]

    terminal = {
        "schema": ARTIFACT_SCHEMA,
        "schema_version": ARTIFACT_SCHEMA_VERSION,
        "kind": "terminal",
        "baseline_tails": b_tails,
        "candidate_tails": b_tails,
        "aa_control_tails": aa_tails,
        "aa_noise": aa_noise,
        "speedup_admissible": False,
        "baseline_sustained_accepted_per_min": b_rate,
        "aa_sustained_accepted_per_min": aa_rate if aa_pass is not None else None,
        "baseline_p50_ms": round(int(b_tails["p50_ns"]) / 1_000_000.0, 3),  # type: ignore[index]
        "baseline_p99_ms": round(int(b_tails["p99_ns"]) / 1_000_000.0, 3),  # type: ignore[index]
        "aa_p50_ms": round(int(aa_tails["p50_ns"]) / 1_000_000.0, 3) if aa_pass is not None else None,  # type: ignore[index]
        "aa_p99_ms": round(int(aa_tails["p99_ns"]) / 1_000_000.0, 3) if aa_pass is not None else None,  # type: ignore[index]
        "refusal_onset_offered_per_min": baseline_pass["refusal_onset_offered_per_min"],
        "throttle_onset_offered_per_min": baseline_pass["throttle_onset_offered_per_min"],
        "aa_refusal_onset_offered_per_min": (
            aa_pass["refusal_onset_offered_per_min"] if aa_pass is not None else None
        ),
        "aa_throttle_onset_offered_per_min": (
            aa_pass["throttle_onset_offered_per_min"] if aa_pass is not None else None
        ),
        "baseline_oracle": baseline_pass["oracle"],
        "aa_oracle": aa_pass["oracle"] if aa_pass is not None else None,
        "negative_results": negative_results,
    }
    lines.append(json.dumps(terminal, separators=(",", ":"), sort_keys=True))
    return "\n".join(lines) + "\n", terminal


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def _resolve_git_sha(repo_root: Path, git_bin: str) -> str:
    proc = subprocess.run(
        [git_bin, "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def _parse_steps(raw: str) -> list[float]:
    steps: list[float] = []
    for tok in raw.split(","):
        tok = tok.strip()
        if not tok:
            continue
        val = float(tok)
        if val <= 0.0:
            raise PushWorkloadError(f"step rate must be > 0, got {val}")
        steps.append(val)
    if not steps:
        raise PushWorkloadError("at least one step rate is required")
    return steps


def _load_external_token(token_file: str | None, token_env: str | None) -> str | None:
    if token_file and token_env:
        raise PushWorkloadError("specify at most one of --token-file or --token-env")
    if token_file:
        return Path(token_file).read_text(encoding="utf-8").strip()
    if token_env:
        val = os.environ.get(token_env, "").strip()
        if not val:
            raise PushWorkloadError(f"environment variable {token_env} is unset or empty")
        return val
    return None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="FrankenGit multi-agent push throughput benchmark harness (frankengit-epic-zy8q.54)"
    )
    parser.add_argument(
        "--mode",
        choices=("loopback", "external"),
        default="loopback",
        help="loopback starts a fresh fg serve-http per pass; external targets --target-url",
    )
    parser.add_argument("--fg", dest="fg_bin", default=os.environ.get("FG_BIN", ""))
    parser.add_argument("--git", dest="git_bin", default=os.environ.get("GIT_ORACLE_BIN", "git"))
    parser.add_argument("--target-url", default="")
    parser.add_argument("--token-file", default=None)
    parser.add_argument("--token-env", default=None)
    parser.add_argument("--agents", type=int, default=16)
    parser.add_argument("--steps", default="15,30,60,120")
    parser.add_argument("--step-seconds", type=float, default=600.0)
    parser.add_argument("--main-every", type=int, default=4)
    parser.add_argument("--max-retries", type=int, default=3)
    parser.add_argument("--ledger-lines", type=int, default=1200)
    parser.add_argument(
        "--principal-mode",
        choices=("per-agent", "shared"),
        default="per-agent",
        help="loopback credential model: per-agent gives each agent its own PrincipalId; shared shares one principal (hits PushQuota::default 120/min)",
    )
    parser.add_argument("--max-in-flight", type=int, default=16)
    parser.add_argument("--session-timeout-secs", type=int, default=120)
    parser.add_argument("--trace-repo", default=None)
    parser.add_argument("--trace-range", default=None)
    parser.add_argument("--aa-control", action="store_true")
    parser.add_argument("--stop-on-throttle", action="store_true")
    parser.add_argument("--build-profile", default="release-perf")
    parser.add_argument("--out", required=True, help="Output path for benchmark.ndjson artifact")
    parser.add_argument("--summary-out", default=None, help="Optional JSON summary output path")
    parser.add_argument("--work-dir", default=None, help="Optional empty scratch directory")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[2]))

    args = parser.parse_args(argv)
    if args.agents < 1:
        raise PushWorkloadError("--agents must be >= 1")
    steps = _parse_steps(args.steps)
    repo_root = Path(args.repo_root).resolve()
    sha = _resolve_git_sha(repo_root, args.git_bin)

    trace: list[TraceEntry] | None = None
    trace_range: str | None = None
    if args.trace_range:
        trace_repo = Path(args.trace_repo).resolve() if args.trace_repo else repo_root
        trace = extract_trace(trace_repo, args.trace_range, git_bin=args.git_bin)
        trace_range = args.trace_range

    fg_sha256: str | None = None
    if args.mode == "loopback":
        if not args.fg_bin or not os.access(args.fg_bin, os.X_OK):
            raise PushWorkloadError(
                f"--mode loopback requires an executable --fg / FG_BIN, got {args.fg_bin!r}"
            )
        fg_sha256 = _sha256_hex(Path(args.fg_bin).read_bytes())
        external_token = None
    else:
        if not args.target_url:
            raise PushWorkloadError("--mode external requires --target-url")
        external_token = _load_external_token(args.token_file, args.token_env)

    if args.work_dir:
        wpath = Path(args.work_dir).resolve()
        if wpath.exists() and any(wpath.iterdir()):
            raise PushWorkloadError(f"--work-dir {wpath} already exists and is non-empty")
        wpath.mkdir(parents=True, exist_ok=True)
        temp_ctx = None
        work_root = wpath
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix="fg-push-bench-")
        work_root = Path(temp_ctx.name)

    try:
        seed_dir = work_root / "seed-repo"
        if args.mode == "loopback":
            _seed_source_repo(seed_dir, args.agents, args.ledger_lines, args.git_bin)

        server_meta: dict[str, object] = {
            "mode": args.mode,
            "principal_mode": args.principal_mode if args.mode == "loopback" else "external",
            "max_in_flight": args.max_in_flight if args.mode == "loopback" else None,
            "session_timeout_secs": args.session_timeout_secs if args.mode == "loopback" else None,
        }

        active_secrets: list[str] = []
        if external_token:
            active_secrets.append(external_token)

        def execute_variant(variant_name: str) -> dict[str, object]:
            vdir = work_root / variant_name
            vdir.mkdir(parents=True, exist_ok=True)
            if args.mode == "loopback":
                srv = LoopbackFgServer(
                    fg_bin=args.fg_bin,
                    work_dir=vdir,
                    seed_dir=seed_dir,
                    agents=args.agents,
                    principal_mode=args.principal_mode,
                    max_in_flight=args.max_in_flight,
                    session_timeout_secs=args.session_timeout_secs,
                )
                active_secrets.extend(srv.agent_tokens)
                url = srv.start()
                try:
                    res = run_pass(
                        variant=variant_name,
                        sha=sha,
                        target_url=url,
                        token=srv.token,
                        agent_tokens=srv.agent_tokens,
                        work_dir=vdir / "agents",
                        agents=args.agents,
                        steps=steps,
                        step_seconds=args.step_seconds,
                        main_every=args.main_every,
                        max_retries=args.max_retries,
                        trace=trace,
                        stop_on_throttle=args.stop_on_throttle,
                        git_bin=args.git_bin,
                    )
                finally:
                    srv.stop()
                server_meta[f"{variant_name}_drained"] = srv.drained
                if not srv.drained:
                    raise PushWorkloadError(
                        f"fg serve-http did not drain cleanly for {variant_name}: {srv.stderr_tail}"
                    )
                return res
            else:
                return run_pass(
                    variant=variant_name,
                    sha=sha,
                    target_url=args.target_url,
                    token=external_token,
                    work_dir=vdir / "agents",
                    agents=args.agents,
                    steps=steps,
                    step_seconds=args.step_seconds,
                    main_every=args.main_every,
                    max_retries=args.max_retries,
                    trace=trace,
                    stop_on_throttle=args.stop_on_throttle,
                    git_bin=args.git_bin,
                )

        baseline = execute_variant("baseline")
        aa = execute_variant("aa_control") if args.aa_control else None

        target_label = "loopback:fg-serve-http" if args.mode == "loopback" else sanitize_url(args.target_url)
        replay_cmd = (
            f"FG_BIN={args.fg_bin or '<fg>'} python3 scripts/bench/push_workload.py "
            f"--mode {args.mode} --agents {args.agents} --steps {args.steps} "
            f"--step-seconds {args.step_seconds} --max-in-flight {args.max_in_flight}"
            + (f" --trace-range {trace_range}" if trace_range else "")
            + (" --aa-control" if args.aa_control else "")
            + f" --out {args.out}"
        )
        ndjson, terminal = build_evidence_ndjson(
            repo_root=repo_root,
            sha=sha,
            target_label=target_label,
            build_profile=args.build_profile,
            fg_bin_sha256=fg_sha256,
            agents=args.agents,
            steps=steps,
            step_seconds=args.step_seconds,
            trace_range=trace_range,
            replay_command=replay_cmd,
            baseline_pass=baseline,
            aa_pass=aa,
            server_metadata=server_meta,
        )

        # Final defense-in-depth redaction check before writing any artifact
        for secret in active_secrets:
            if secret and secret in ndjson:
                raise PushWorkloadError(
                    "credential redaction self-check failed before artifact write"
                )

        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(ndjson, encoding="utf-8")

        summary_obj = {
            "sha": sha,
            "target": target_label,
            "agents": args.agents,
            "steps": steps,
            "step_seconds": args.step_seconds,
            "baseline_step_summaries": baseline["step_summaries"],
            "aa_step_summaries": aa["step_summaries"] if aa is not None else None,
            "terminal": terminal,
            "server": server_meta,
        }
        if args.summary_out:
            spath = Path(args.summary_out)
            spath.parent.mkdir(parents=True, exist_ok=True)
            spath.write_text(json.dumps(summary_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        print(json.dumps(terminal, sort_keys=True))
        return 0
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except PushWorkloadError as exc:
        print(f"push_workload error: {exc}", file=sys.stderr)
        raise SystemExit(2)
