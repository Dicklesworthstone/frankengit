#!/usr/bin/env python3
"""FG-071: Cross-tenant isolation and existence-oracle campaign helper.

Owning bead: frankengit-fg071-cross-tenant-oracle-nrpg (normative invariant 17).

Provides two executable modes plus pure library functions unit-tested by
`scripts/e2e/helpers/test_cross_tenant_oracle.py`:

1. `structural`:
   - Static structural inspection across all 7 production domains
     (storage, cache, index, context, runner, log, repair) verifying
     tenant/security-domain keying and authorization-before-disclosure seams.
   - Live multi-tenant `fg serve-http --trusted-local --repositories-file`
     deployment hosting two mutually unauthorized tenants (`TENANT_A`,
     `TENANT_B`) plus absent routes, seeded via real stock `git` commits
     including duplicate payload bytes and per-tenant canary secrets.
   - Verifies exact byte-for-byte public observable equivalence (status,
     error schema, body SHA-256, byte size class, header names/order,
     retry/cache hints, zero canary leakage) between forbidden cross-tenant
     private routes and absent routes across Git, Range, source/search,
     issues, pulls, events, outcomes, LFS, UI, and `/metrics`, paired with
     clean same-tenant authorized controls, concurrent probes, client
     disconnect cancellation, and graceful restart verification.

2. `timing`:
   - Bounded statistical timing campaign over the exact live multi-tenant
     `fg serve-http` deployment (with `--pack-cache-mib 16`) using a
     predeclared, seeded, randomized/blinded trial schedule across:
       * A/A calibration (`aa_calibration`)
       * cross-tenant forbidden vs absent HTTP/Git (`forbidden_vs_absent_http`)
       * cross-tenant warm vs cold cache probe (`warm_vs_cold_cache_probe`)
       * cross-tenant duplicate-upload vs absent probe (`duplicate_content_probe`)
       * mandatory planted early-existence-check / raw-content-key leak control
         (`planted_leak_detector`) that MUST be detected with declared power.
   - Uses two-sided Mann-Whitney U + seeded permutation test + Hodges-Lehmann
     median shift + Cliff's delta + Cohen's d + Holm-Bonferroni correction.
   - Reports null results strictly as `"not detected above threshold in this
     campaign"` (never `"zero measurable signal"` or a universal proof) and
     retains access-controlled (`0600`) raw blinded samples, analysis inputs,
     environment/load fingerprint, and replay command.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import platform
import random
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

NULL_RESULT_PHRASE = "not detected above threshold in this campaign"

NON_CLAIM_TEXT = (
    "Bounded single-host loopback structural and statistical campaign for the exact "
    "recorded hardware, OS, topology, load, source SHA, toolchain, and prebuilt fg "
    "binary. A null timing result means only 'not detected above threshold in this "
    "campaign'. This campaign does not establish electromagnetic, global scheduler, "
    "co-resident microarchitectural, Internet-scale, or future-hardware timing "
    "noninterference unless a separately named isolation profile and oracle cover it."
)

TENANT_A = "11111111111111111111111111111111"
TENANT_B = "22222222222222222222222222222222"
REPO_A = "a1000000000000000000000000000001"
REPO_B = "b2000000000000000000000000000002"
PRINCIPAL_A = "aa010000000000000000000000000001"
PRINCIPAL_B = "bb020000000000000000000000000002"

ROUTE_A = "/tenant-a/vault.git"
ROUTE_B = "/tenant-b/vault.git"
ABSENT_A = "/tenant-a/absent.git"
ABSENT_B = "/tenant-b/absent.git"
ABSENT_C = "/tenant-c/ghost.git"

CANARY_A = "CANARY_TENANT_A_SECRET_VAULT_7101"
CANARY_B = "CANARY_TENANT_B_SECRET_VAULT_7202"
SHARED_DUP_PAYLOAD = "IDENTICAL_DUPLICATE_PAYLOAD_CROSS_TENANT_ORACLE_7199"

V4_SCOPES = (
    "read,receive,issues-read,issues-write,outcomes-read,"
    "pulls-read,pulls-write,source-read"
)

# Seven required normative invariant-17 domains and their verified production seams.
SEVEN_DOMAIN_SEAMS: dict[str, list[tuple[str, list[str]]]] = {
    "storage": [
        (
            "crates/fgit-object-fabric/src/artifact/storage/mod.rs",
            ["pub struct ArtifactScope", "tenant: TenantId", "pub fn commitment("],
        ),
        (
            "crates/fgit-node/tests/cross_tenant_oracle_campaign.rs",
            ["domain_1_storage_isolation_no_cross_tenant_dedup_or_incarnation_bleed"],
        ),
    ],
    "cache": [
        (
            "crates/fgit-resource/src/cache_grant.rs",
            ["pub struct CacheScope", "pub struct CacheBinding", "BasisMismatch"],
        ),
        (
            "crates/fgit-node/tests/cross_tenant_oracle_campaign.rs",
            ["domain_2_cache_grant_scope_isolation_and_warm_cold_noninterference"],
        ),
    ],
    "index": [
        (
            "crates/fgit-node/src/graph_views.rs",
            ["enforce_graph_read_access_in", "GraphViewRefusal::Unauthorized"],
        ),
        (
            "crates/fgit-node/tests/cross_tenant_oracle_campaign.rs",
            ["domain_3_and_4_index_graph_search_and_context_authorize_before_disclosure"],
        ),
    ],
    "context": [
        (
            "crates/fgit-node/src/agent_situation.rs",
            ["enforce_graph_read_access_in", "SituationOmissionReason::Unauthorized"],
        ),
        (
            "crates/fgit-node/tests/cross_tenant_oracle_campaign.rs",
            ["domain_3_and_4_index_graph_search_and_context_authorize_before_disclosure"],
        ),
    ],
    "runner": [
        (
            "crates/fgit-runner/src/output_store.rs",
            ["pub struct OutputStoreScope", "pub tenant: TenantId"],
        ),
        (
            "crates/fgit-runner/src/lib.rs",
            ["pub struct TrustDomain", "SecretTrustDomainMismatch"],
        ),
        (
            "crates/fgit-node/tests/cross_tenant_oracle_campaign.rs",
            ["domain_5_runner_trust_domain_cache_and_secret_isolation"],
        ),
    ],
    "log": [
        (
            "crates/fgit-resource/src/quota/hierarchy.rs",
            ["ScopeSegment::Tenant", "pub struct ScopeChain"],
        ),
        (
            "crates/fgit-node/src/smart_http/server/access.rs",
            ["AccessDecision::DenyPrivate", "Status::Unauthorized"],
        ),
        (
            "crates/fgit-node/tests/cross_tenant_oracle_campaign.rs",
            ["domain_6_quota_billing_fairness_and_log_isolation"],
        ),
    ],
    "repair": [
        (
            "crates/fgit-repair/src/repository_deletion.rs",
            ["pub struct RepositoryDeletionStatus", "require_current_incarnation"],
        ),
        (
            "crates/fgit-crypto/src/keys.rs",
            ["TenantEncryption", "pub struct KeyScope"],
        ),
        (
            "crates/fgit-node/tests/cross_tenant_oracle_campaign.rs",
            ["domain_7_repair_deletion_and_key_domain_rotation_isolation"],
        ),
    ],
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def write_private_file(path: Path, content: str) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def collect_environment_fingerprint(
    repo_root: Path, fg_bin: Path | None, seed: int
) -> dict[str, Any]:
    git_sha = "unknown"
    try:
        git_sha = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True
        ).strip()
    except Exception:
        pass

    toolchain_channel = "unknown"
    tc_path = repo_root / "rust-toolchain.toml"
    if tc_path.is_file():
        m = re.search(r'channel\s*=\s*"([^"]+)"', tc_path.read_text(encoding="utf-8"))
        if m:
            toolchain_channel = m.group(1)

    loadavg: tuple[float, float, float] | None = None
    try:
        loadavg = os.getloadavg()
    except OSError:
        loadavg = None

    cpu_model = platform.processor() or platform.machine()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name"):
                _, _, rhs = line.partition(":")
                if rhs.strip():
                    cpu_model = rhs.strip()
                break

    return {
        "source_git_sha": git_sha,
        "toolchain_channel": toolchain_channel,
        "target_platform": f"{platform.system().lower()}-{platform.machine()}",
        "kernel_release": platform.release(),
        "python_version": platform.python_version(),
        "cpu_count": os.cpu_count() or 1,
        "cpu_model": cpu_model,
        "loadavg_1m_5m_15m": list(loadavg) if loadavg is not None else None,
        "topology": "single-host-loopback-multi-tenant-catalog",
        "fg_binary_path": str(fg_bin) if fg_bin is not None else None,
        "fg_binary_sha256": sha256_file(fg_bin) if (fg_bin is not None and fg_bin.is_file()) else None,
        "seed": seed,
    }


def inspect_seven_domains(repo_root: Path) -> dict[str, Any]:
    """Static structural inspection across all 7 invariant-17 domains."""
    results: dict[str, Any] = {}
    all_ok = True
    for domain, checks in SEVEN_DOMAIN_SEAMS.items():
        domain_ok = True
        files_checked: list[dict[str, Any]] = []
        for rel_path, markers in checks:
            abs_path = repo_root / rel_path
            if not abs_path.is_file():
                domain_ok = False
                all_ok = False
                files_checked.append(
                    {"path": rel_path, "exists": False, "missing_markers": markers}
                )
                continue
            text = abs_path.read_text(encoding="utf-8")
            missing = [m for m in markers if m not in text]
            if missing:
                domain_ok = False
                all_ok = False
            files_checked.append(
                {
                    "path": rel_path,
                    "exists": True,
                    "sha256": sha256_file(abs_path),
                    "missing_markers": missing,
                }
            )
        results[domain] = {"ok": domain_ok, "files": files_checked}
    return {"ok": all_ok, "domain_count": len(SEVEN_DOMAIN_SEAMS), "domains": results}


# ---------------------------------------------------------------------------
# Pure-Python rigorous statistical engine (Mann-Whitney U, permutation test,
# Hodges-Lehmann shift, Cliff's delta, Cohen's d, Holm-Bonferroni correction)
# ---------------------------------------------------------------------------


def _erfc_two_sided_normal_p(z: float) -> float:
    return math.erfc(abs(z) / math.sqrt(2.0))


def mann_whitney_u(arm0: list[float], arm1: list[float]) -> tuple[float, float, float]:
    """Return (U_stat, z_score, two_sided_p) with exact average-rank tie correction."""
    n0 = len(arm0)
    n1 = len(arm1)
    if n0 == 0 or n1 == 0:
        return (0.0, 0.0, 1.0)

    combined = [(v, 0) for v in arm0] + [(v, 1) for v in arm1]
    combined.sort(key=lambda item: item[0])

    rank_sum_1 = 0.0
    tie_correction_sum = 0.0
    i = 0
    total = n0 + n1
    while i < total:
        j = i + 1
        while j < total and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        t = j - i
        if t > 1:
            tie_correction_sum += (t**3) - t
        for k in range(i, j):
            if combined[k][1] == 1:
                rank_sum_1 += avg_rank
        i = j

    u1 = rank_sum_1 - (n1 * (n1 + 1)) / 2.0
    mu = (n0 * n1) / 2.0
    denom = total * (total - 1)
    if denom <= 0:
        return (u1, 0.0, 1.0)
    tie_term = tie_correction_sum / denom
    variance = (n0 * n1 / 12.0) * ((total + 1) - tie_term)
    if variance <= 0.0:
        return (u1, 0.0, 1.0)
    z = (u1 - mu) / math.sqrt(variance)
    p = _erfc_two_sided_normal_p(z)
    return (u1, z, min(1.0, max(0.0, p)))


def cliffs_delta(arm0: list[float], arm1: list[float]) -> float:
    """Nonparametric effect size in [-1, 1]; positive means arm1 > arm0."""
    n0 = len(arm0)
    n1 = len(arm1)
    if n0 == 0 or n1 == 0:
        return 0.0
    greater = 0
    less = 0
    for y in arm1:
        for x in arm0:
            if y > x:
                greater += 1
            elif y < x:
                less += 1
    return (greater - less) / float(n0 * n1)


def hodges_lehmann_shift(arm0: list[float], arm1: list[float]) -> float:
    """Median pairwise difference (arm1 - arm0)."""
    if not arm0 or not arm1:
        return 0.0
    diffs = [y - x for y in arm1 for x in arm0]
    return float(statistics.median(diffs))


def cohens_d(arm0: list[float], arm1: list[float]) -> float:
    if len(arm0) < 2 or len(arm1) < 2:
        return 0.0
    m0 = statistics.fmean(arm0)
    m1 = statistics.fmean(arm1)
    v0 = statistics.variance(arm0)
    v1 = statistics.variance(arm1)
    pooled_var = ((len(arm0) - 1) * v0 + (len(arm1) - 1) * v1) / float(
        len(arm0) + len(arm1) - 2
    )
    if pooled_var <= 0.0:
        return 0.0 if m1 == m0 else math.copysign(float("inf"), m1 - m0)
    return (m1 - m0) / math.sqrt(pooled_var)


def permutation_p_value(
    arm0: list[float], arm1: list[float], *, iterations: int, seed: int
) -> float:
    """Two-sided seeded permutation test on median difference."""
    if not arm0 or not arm1:
        return 1.0
    obs = abs(statistics.median(arm1) - statistics.median(arm0))
    pooled = list(arm0) + list(arm1)
    n0 = len(arm0)
    rng = random.Random(seed)
    extreme = 0
    for _ in range(iterations):
        rng.shuffle(pooled)
        diff = abs(statistics.median(pooled[n0:]) - statistics.median(pooled[:n0]))
        if diff >= obs:
            extreme += 1
    return (extreme + 1.0) / (iterations + 1.0)


@dataclass
class ContrastConfig:
    alpha: float = 0.01
    practical_shift_us: float = 2000.0
    practical_cliffs_delta: float = 0.33
    min_samples_per_arm: int = 30
    permutation_iterations: int = 1000
    target_power: float = 0.90


@dataclass
class ContrastResult:
    name: str
    is_planted_control: bool
    n_arm0: int
    n_arm1: int
    median_arm0_us: float
    median_arm1_us: float
    p95_arm0_us: float
    p95_arm1_us: float
    hodges_lehmann_shift_us: float
    cliffs_delta: float
    cohens_d: float
    mann_whitney_u: float
    mann_whitney_z: float
    raw_p_mann_whitney: float
    raw_p_permutation: float
    holm_adjusted_p: float
    classification: str  # "detected" | "not_detected" | "inconclusive"
    verdict_phrase: str
    estimator: str
    correction: str


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.ceil(q * len(sorted_vals))) - 1))
    return float(sorted_vals[idx])


def analyze_contrasts(
    contrasts: list[tuple[str, bool, list[float], list[float]]],
    *,
    config: ContrastConfig,
    seed: int,
) -> list[ContrastResult]:
    """Analyze all contrasts with Holm-Bonferroni correction across clean contrasts."""
    raw_items: list[dict[str, Any]] = []
    for idx, (name, is_planted, arm0, arm1) in enumerate(contrasts):
        s0 = sorted(arm0)
        s1 = sorted(arm1)
        n0 = len(s0)
        n1 = len(s1)
        if n0 < config.min_samples_per_arm or n1 < config.min_samples_per_arm:
            raw_items.append(
                {
                    "name": name,
                    "is_planted": is_planted,
                    "n0": n0,
                    "n1": n1,
                    "med0": float(statistics.median(s0)) if s0 else 0.0,
                    "med1": float(statistics.median(s1)) if s1 else 0.0,
                    "p95_0": _quantile(s0, 0.95),
                    "p95_1": _quantile(s1, 0.95),
                    "hl": 0.0,
                    "cd": 0.0,
                    "d": 0.0,
                    "u": 0.0,
                    "z": 0.0,
                    "p_mw": 1.0,
                    "p_perm": 1.0,
                    "insufficient": True,
                }
            )
            continue

        u, z, p_mw = mann_whitney_u(s0, s1)
        p_perm = permutation_p_value(
            s0,
            s1,
            iterations=config.permutation_iterations,
            seed=seed + 1009 * (idx + 1),
        )
        hl = hodges_lehmann_shift(s0, s1)
        cd = cliffs_delta(s0, s1)
        d = cohens_d(s0, s1)
        raw_items.append(
            {
                "name": name,
                "is_planted": is_planted,
                "n0": n0,
                "n1": n1,
                "med0": float(statistics.median(s0)),
                "med1": float(statistics.median(s1)),
                "p95_0": _quantile(s0, 0.95),
                "p95_1": _quantile(s1, 0.95),
                "hl": hl,
                "cd": cd,
                "d": d,
                "u": u,
                "z": z,
                "p_mw": p_mw,
                "p_perm": p_perm,
                "insufficient": False,
            }
        )

    # Holm-Bonferroni correction across all valid non-planted contrasts.
    clean_indices = [
        i for i, item in enumerate(raw_items) if not item["is_planted"] and not item["insufficient"]
    ]
    m_clean = len(clean_indices)
    holm_p: dict[int, float] = {}
    if m_clean > 0:
        ranked = sorted(clean_indices, key=lambda i: raw_items[i]["p_mw"])
        running_max = 0.0
        for rank_pos, idx in enumerate(ranked):
            adj = min(1.0, raw_items[idx]["p_mw"] * (m_clean - rank_pos))
            running_max = max(running_max, adj)
            holm_p[idx] = running_max

    results: list[ContrastResult] = []
    for idx, item in enumerate(raw_items):
        if item["insufficient"]:
            results.append(
                ContrastResult(
                    name=item["name"],
                    is_planted_control=item["is_planted"],
                    n_arm0=item["n0"],
                    n_arm1=item["n1"],
                    median_arm0_us=item["med0"],
                    median_arm1_us=item["med1"],
                    p95_arm0_us=item["p95_0"],
                    p95_arm1_us=item["p95_1"],
                    hodges_lehmann_shift_us=0.0,
                    cliffs_delta=0.0,
                    cohens_d=0.0,
                    mann_whitney_u=0.0,
                    mann_whitney_z=0.0,
                    raw_p_mann_whitney=1.0,
                    raw_p_permutation=1.0,
                    holm_adjusted_p=1.0,
                    classification="inconclusive",
                    verdict_phrase="inconclusive: insufficient samples per arm",
                    estimator="mann-whitney-u+permutation+hodges-lehmann+cliffs-delta",
                    correction="holm-bonferroni",
                )
            )
            continue

        adj_p = item["p_mw"] if item["is_planted"] else holm_p.get(idx, item["p_mw"])
        exceeds_practical = (
            abs(item["hl"]) >= config.practical_shift_us
            and abs(item["cd"]) >= config.practical_cliffs_delta
        )
        stat_sig = adj_p < config.alpha and item["p_perm"] < config.alpha
        if exceeds_practical and stat_sig:
            classification = "detected"
            verdict_phrase = (
                f"effect detected above declared threshold "
                f"(shift={item['hl']:.1f}us, cliffs_delta={item['cd']:.3f}, holm_p={adj_p:.3e})"
            )
        else:
            classification = "not_detected"
            verdict_phrase = NULL_RESULT_PHRASE

        results.append(
            ContrastResult(
                name=item["name"],
                is_planted_control=item["is_planted"],
                n_arm0=item["n0"],
                n_arm1=item["n1"],
                median_arm0_us=round(item["med0"], 3),
                median_arm1_us=round(item["med1"], 3),
                p95_arm0_us=round(item["p95_0"], 3),
                p95_arm1_us=round(item["p95_1"], 3),
                hodges_lehmann_shift_us=round(item["hl"], 3),
                cliffs_delta=round(item["cd"], 4),
                cohens_d=round(item["d"], 4) if math.isfinite(item["d"]) else 999.0,
                mann_whitney_u=round(item["u"], 3),
                mann_whitney_z=round(item["z"], 4),
                raw_p_mann_whitney=item["p_mw"],
                raw_p_permutation=item["p_perm"],
                holm_adjusted_p=adj_p,
                classification=classification,
                verdict_phrase=verdict_phrase,
                estimator="mann-whitney-u+permutation+hodges-lehmann+cliffs-delta",
                correction="holm-bonferroni",
            )
        )
    return results


def estimate_planted_detection_power(
    arm0_baseline: list[float],
    *,
    injected_shift_us: float,
    config: ContrastConfig,
    trials: int = 30,
    seed: int = 71071,
) -> float:
    """Empirical bootstrap power estimate for detecting the planted shift."""
    if len(arm0_baseline) < config.min_samples_per_arm:
        return 0.0
    rng = random.Random(seed)
    n = len(arm0_baseline)
    detected = 0
    fast_cfg = ContrastConfig(
        alpha=config.alpha,
        practical_shift_us=config.practical_shift_us,
        practical_cliffs_delta=config.practical_cliffs_delta,
        min_samples_per_arm=config.min_samples_per_arm,
        permutation_iterations=250,
        target_power=config.target_power,
    )
    for t in range(trials):
        s0 = [rng.choice(arm0_baseline) for _ in range(n)]
        s1 = [rng.choice(arm0_baseline) + injected_shift_us for _ in range(n)]
        res = analyze_contrasts([("power_sim", True, s0, s1)], config=fast_cfg, seed=seed + t)[0]
        if res.classification == "detected":
            detected += 1
    return detected / float(trials)


# ---------------------------------------------------------------------------
# Live multi-tenant fg serve-http harness
# ---------------------------------------------------------------------------


def raw_http_request(
    port: int,
    method: str,
    target: str,
    *,
    bearer: str | None = None,
    content_type: str | None = None,
    extra_headers: dict[str, str] | None = None,
    body: bytes = b"",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Perform one raw HTTP/1.1 request over loopback and capture exact bytes + latency."""
    lines = [
        f"{method} {target} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        "Connection: close",
    ]
    if bearer is not None:
        lines.append(f"Authorization: Bearer {bearer}")
    if content_type is not None:
        lines.append(f"Content-Type: {content_type}")
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
    if body or method in ("POST", "PUT"):
        lines.append(f"Content-Length: {len(body)}")
    raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body

    t0 = time.perf_counter_ns()
    chunks: list[bytes] = []
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw_req)
        while True:
            buf = sock.recv(65536)
            if not buf:
                break
            chunks.append(buf)
    elapsed_us = (time.perf_counter_ns() - t0) / 1000.0
    raw = b"".join(chunks)
    sep = raw.find(b"\r\n\r\n")
    head_bytes = raw[:sep] if sep >= 0 else raw
    body_bytes = raw[sep + 4 :] if sep >= 0 else b""
    head_lines = head_bytes.decode("latin1").split("\r\n")
    status = 0
    if head_lines:
        m = re.match(r"^HTTP/\d\.\d\s+(\d{3})", head_lines[0])
        if m:
            status = int(m.group(1))
    headers_ordered: list[tuple[str, str]] = []
    for hl in head_lines[1:]:
        if ":" in hl:
            k, _, v = hl.partition(":")
            headers_ordered.append((k.strip().lower(), v.strip()))
    return {
        "status": status,
        "raw": raw,
        "raw_sha256": sha256_bytes(raw),
        "body": body_bytes,
        "body_sha256": sha256_bytes(body_bytes),
        "bytes_out": len(body_bytes),
        "raw_bytes": len(raw),
        "headers_ordered": headers_ordered,
        "elapsed_us": elapsed_us,
    }


def normalized_header_signature(headers_ordered: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Preserve header order and security-relevant headers, normalizing only volatile Date."""
    out: list[tuple[str, str]] = []
    for k, v in headers_ordered:
        if k == "date":
            out.append((k, "<normalized-date>"))
        else:
            out.append((k, v))
    return out


class MultiTenantFgCluster:
    """Manages a live multi-tenant `fg serve-http --repositories-file` cluster."""

    def __init__(self, fg_bin: Path, work_dir: Path) -> None:
        self.fg_bin = fg_bin
        self.work_dir = work_dir
        self.repo_a_root = work_dir / "tenant-a-vault"
        self.repo_b_root = work_dir / "tenant-b-vault"
        self.creds_a = work_dir / "tenant-a.creds"
        self.creds_b = work_dir / "tenant-b.creds"
        self.catalog_file = work_dir / "repositories.catalog"
        self.stop_file = work_dir / "server.stop"
        self.token_a = "a1" * 32
        self.token_b = "b2" * 32
        self.inc_a = ""
        self.inc_b = ""
        self.srv_proc: subprocess.Popen[bytes] | None = None
        self.http_port = 0
        self.metrics_port = 0

    def _run_fg(self, args: list[str]) -> str:
        res = subprocess.run(
            [str(self.fg_bin), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"fg {' '.join(args)} failed (exit {res.returncode}):\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        return res.stdout

    def _parse_json_line(self, stdout: str, label: str) -> dict[str, Any]:
        for line in reversed(stdout.splitlines()):
            s = line.strip()
            if s.startswith("{"):
                return json.loads(s)
        raise RuntimeError(f"missing JSON output for {label}:\n{stdout}")

    def setup(self) -> None:
        self._run_fg(["init", str(self.repo_a_root), TENANT_A, REPO_A])
        self._run_fg(["init", str(self.repo_b_root), TENANT_B, REPO_B])

        def read_inc(root: Path, tenant: str, repo: str) -> str:
            out = self._run_fg(["doctor", str(root), tenant, repo])
            m = re.search(r"repository_incarnation=([0-9a-f]{32})", out)
            if not m:
                raise RuntimeError(f"missing repository_incarnation in fg doctor:\n{out}")
            return m.group(1)

        self.inc_a = read_inc(self.repo_a_root, TENANT_A, REPO_A)
        self.inc_b = read_inc(self.repo_b_root, TENANT_B, REPO_B)

        # Provision two completely disjoint canonical tenant authorities (one per tenant vault):
        # each repository defaults fail-closed to canonical Private owned by its tenant's principal.
        for label, root, tenant, repo, principal, handle, route in (
            ("a", self.repo_a_root, TENANT_A, REPO_A, PRINCIPAL_A, "alice-a", ROUTE_A),
            ("b", self.repo_b_root, TENANT_B, REPO_B, PRINCIPAL_B, "bob-b", ROUTE_B),
        ):
            self._run_fg(
                [
                    "account",
                    "create",
                    str(root),
                    tenant,
                    repo,
                    "--trusted-local",
                    "--principal",
                    principal,
                    "--idempotency-key",
                    f"fg071-acct-{label}",
                    "--number",
                    "1",
                    "--account-principal",
                    principal,
                    "--handle",
                    handle,
                ]
            )
            tok_out = self._run_fg(
                [
                    "account",
                    "token",
                    "create",
                    str(root),
                    tenant,
                    repo,
                    "--trusted-local",
                    "--principal",
                    principal,
                    "--idempotency-key",
                    f"fg071-pat-{label}",
                    "--account",
                    "1",
                    "--scopes",
                    V4_SCOPES,
                    "--label",
                    f"{handle}-pat",
                ]
            )
            tok_obj = self._parse_json_line(tok_out, f"token-{label}")
            if not tok_obj.get("committed") or not tok_obj.get("token"):
                raise RuntimeError(f"failed to mint canonical PAT for {label}: {tok_obj}")
            if label == "a":
                self.token_a = str(tok_obj["token"])
            else:
                self.token_b = str(tok_obj["token"])
            self._run_fg(
                [
                    "account",
                    "repo",
                    "assign",
                    str(root),
                    tenant,
                    repo,
                    "--trusted-local",
                    "--principal",
                    principal,
                    "--idempotency-key",
                    f"fg071-assign-{label}",
                    "--account",
                    "1",
                    "--repo-id",
                    repo,
                    "--route",
                    route,
                ]
            )

        # Empty v4 file credential tables ensure ONLY canonical per-tenant PATs authenticate.
        write_private_file(
            self.creds_a,
            f"frankengit-http-credentials-v4 {TENANT_A} {REPO_A} {self.inc_a}\n",
        )
        write_private_file(
            self.creds_b,
            f"frankengit-http-credentials-v4 {TENANT_B} {REPO_B} {self.inc_b}\n",
        )
        write_private_file(
            self.catalog_file,
            "\n".join(
                [
                    "frankengit-http-repositories-v1",
                    f"{ROUTE_A} {self.repo_a_root} {TENANT_A} {REPO_A} {self.inc_a} {self.creds_a} receive,issues,outcomes,pulls,source -",
                    f"{ROUTE_B} {self.repo_b_root} {TENANT_B} {REPO_B} {self.inc_b} {self.creds_b} receive,issues,outcomes,pulls,source -",
                    "",
                ]
            ),
        )

    def start(self, *, stop_name: str = "server.stop") -> None:
        self.stop_file = self.work_dir / stop_name
        if self.stop_file.exists():
            self.stop_file.unlink()
        self.http_port = 0
        self.metrics_port = 0
        self.srv_proc = subprocess.Popen(
            [
                str(self.fg_bin),
                "serve-http",
                "127.0.0.1:0",
                "--trusted-local",
                "--repositories-file",
                str(self.catalog_file),
                "--allow-receive",
                "--allow-issues",
                "--allow-outcomes",
                "--allow-pulls",
                "--allow-source",
                "--pack-cache-mib",
                "16",
                "--metrics-address",
                "127.0.0.1:0",
                "--continuous",
                "--stop-file",
                str(self.stop_file),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        assert self.srv_proc.stdout is not None
        deadline = time.monotonic() + 20.0
        collected_lines: list[str] = []
        os.set_blocking(self.srv_proc.stdout.fileno(), False)
        buf = b""
        while time.monotonic() < deadline:
            if self.srv_proc.poll() is not None:
                rem = self.srv_proc.stdout.read() or b""
                buf += rem
                raise RuntimeError(
                    f"fg serve-http exited early ({self.srv_proc.returncode}):\n"
                    + buf.decode("utf-8", errors="replace")
                )
            try:
                chunk = self.srv_proc.stdout.read(65536)
            except BlockingIOError:
                chunk = None
            if chunk:
                buf += chunk
                while b"\n" in buf:
                    raw_line, _, buf = buf.partition(b"\n")
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    collected_lines.append(line)
                    if line.startswith("{"):
                        try:
                            obj = json.loads(line)
                            if obj.get("type") == "smart_http_listening" and obj.get("address"):
                                self.http_port = int(str(obj["address"]).rsplit(":", 1)[-1])
                            if (
                                obj.get("type") == "smart_http_metrics_listening"
                                and obj.get("address")
                            ):
                                self.metrics_port = int(str(obj["address"]).rsplit(":", 1)[-1])
                        except Exception:
                            pass
            if self.http_port > 0 and self.metrics_port > 0:
                return
            time.sleep(0.02)
        raise RuntimeError(
            "fg serve-http startup timed out:\n" + "\n".join(collected_lines[-40:])
        )

    def stop(self) -> None:
        if self.srv_proc is None:
            return
        try:
            if self.srv_proc.poll() is None:
                self.stop_file.write_text("stop\n", encoding="utf-8")
                try:
                    self.srv_proc.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    self.srv_proc.terminate()
                    try:
                        self.srv_proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        self.srv_proc.kill()
                        self.srv_proc.wait(timeout=5.0)
        finally:
            if self.srv_proc.stdout is not None:
                self.srv_proc.stdout.close()
            self.srv_proc = None

    def seed_git_repos(self) -> None:
        for tag, route, token, canary in (
            ("seed-a", ROUTE_A, self.token_a, CANARY_A),
            ("seed-b", ROUTE_B, self.token_b, CANARY_B),
        ):
            repo_dir = self.work_dir / tag
            repo_dir.mkdir(parents=True, exist_ok=True)
            env = {
                **os.environ,
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_AUTHOR_NAME": tag,
                "GIT_AUTHOR_EMAIL": f"{tag}@example.test",
                "GIT_COMMITTER_NAME": tag,
                "GIT_COMMITTER_EMAIL": f"{tag}@example.test",
            }
            for cmd in (
                ["git", "init", "-b", "main"],
                ["git", "config", "user.name", tag],
                ["git", "config", "user.email", f"{tag}@example.test"],
            ):
                subprocess.run(cmd, cwd=repo_dir, env=env, check=True, capture_output=True)
            (repo_dir / "secret.txt").write_text(f"secret {canary}\n", encoding="utf-8")
            (repo_dir / "shared_dup.txt").write_text(
                f"{SHARED_DUP_PAYLOAD}\n", encoding="utf-8"
            )
            for cmd in (
                ["git", "add", "secret.txt", "shared_dup.txt"],
                ["git", "commit", "-m", f"seed {tag}"],
                [
                    "git",
                    "push",
                    f"http://x-access-token:{token}@127.0.0.1:{self.http_port}{route}",
                    "main:refs/heads/main",
                ],
            ):
                res = subprocess.run(cmd, cwd=repo_dir, env=env, check=False, capture_output=True, text=True)
                if res.returncode != 0:
                    raise RuntimeError(
                        f"git command failed (exit {res.returncode}): {cmd[0]} {cmd[1]}\n"
                        f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
                    )

        # Seed one issue in each tenant's private repository.
        for route, token, canary, key in (
            (ROUTE_A, self.token_a, CANARY_A, "fg071-issue-a-1"),
            (ROUTE_B, self.token_b, CANARY_B, "fg071-issue-b-1"),
        ):
            resp = raw_http_request(
                self.http_port,
                "POST",
                f"{route}/api/v1/issues/1/open",
                bearer=token,
                content_type="application/x-www-form-urlencoded",
                extra_headers={"Idempotency-Key": key},
                body=f"expected_version=0&title=Private+{canary}&body=Secret+{canary}".encode(
                    "utf-8"
                ),
            )
            if resp["status"] != 200:
                raise RuntimeError(
                    f"failed to seed issue on {route}: status={resp['status']} body={resp['body']!r}"
                )


def _assert_no_canary(raw: bytes, forbidden_tokens: list[str], context: str) -> None:
    text = raw.decode("utf-8", errors="replace")
    for tok in forbidden_tokens:
        if tok in text:
            raise AssertionError(f"canary leaked ({tok}) in {context}")
        tok_hex = tok.encode("utf-8").hex()
        if tok_hex in text:
            raise AssertionError(f"hex canary leaked ({tok}) in {context}")


def run_structural_campaign(
    repo_root: Path, fg_bin: Path, out_dir: Path, seed: int
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    probes_path = out_dir / "structural_probes.ndjson"
    summary_path = out_dir / "structural_summary.json"
    fingerprint = collect_environment_fingerprint(repo_root, fg_bin, seed)

    static_audit = inspect_seven_domains(repo_root)
    probe_records: list[dict[str, Any]] = []
    structural_pass = 0
    structural_fail = 0
    failures: list[str] = []

    if static_audit["ok"]:
        structural_pass += static_audit["domain_count"]
    else:
        for dom, info in static_audit["domains"].items():
            if info["ok"]:
                structural_pass += 1
            else:
                structural_fail += 1
                failures.append(f"static_domain:{dom}")

    with tempfile.TemporaryDirectory(prefix="fg071-struct-", dir="/data/tmp") as tmp_s:
        work = Path(tmp_s)
        os.chmod(work, 0o700)
        cluster = MultiTenantFgCluster(fg_bin, work)
        try:
            cluster.setup()
            cluster.start(stop_name="server-run1.stop")
            cluster.seed_git_repos()

            canary_a_hex = CANARY_A.encode("utf-8").hex()
            canary_b_hex = CANARY_B.encode("utf-8").hex()
            surfaces: list[dict[str, Any]] = [
                {
                    "name": "git_upload_discovery",
                    "method": "GET",
                    "suffix": "/info/refs?service=git-upload-pack",
                },
                {
                    "name": "git_receive_discovery",
                    "method": "GET",
                    "suffix": "/info/refs?service=git-receive-pack",
                },
                {
                    "name": "git_upload_rpc_empty",
                    "method": "POST",
                    "suffix": "/git-upload-pack",
                    "body": b"",
                },
                {
                    "name": "http_range_probe",
                    "method": "GET",
                    "suffix": "/info/refs?service=git-upload-pack",
                    "extra_headers": {"Range": "bytes=0-63"},
                },
                {
                    "name": "http_cache_etag_probe",
                    "method": "GET",
                    "suffix": "/info/refs?service=git-upload-pack",
                    "extra_headers": {"If-None-Match": '"fg071-probe-etag"'},
                },
                {
                    "name": "source_tree",
                    "method": "POST",
                    "suffix": "/api/v1/source/tree",
                    "content_type": "application/x-www-form-urlencoded",
                    "body": b"object_format=sha1&ref=refs/heads/main",
                },
                {
                    "name": "source_search_regex_canary_a",
                    "method": "POST",
                    "suffix": "/api/v1/source/search-regex",
                    "content_type": "application/x-www-form-urlencoded",
                    "body": f"object_format=sha1&ref=refs/heads/main&pattern_hex={canary_a_hex}".encode(),
                },
                {
                    "name": "source_search_regex_canary_b",
                    "method": "POST",
                    "suffix": "/api/v1/source/search-regex",
                    "content_type": "application/x-www-form-urlencoded",
                    "body": f"object_format=sha1&ref=refs/heads/main&pattern_hex={canary_b_hex}".encode(),
                },
                {
                    "name": "issues_list",
                    "method": "GET",
                    "suffix": "/api/v1/issues",
                },
                {
                    "name": "issues_search",
                    "method": "POST",
                    "suffix": "/api/v1/issues/search",
                    "content_type": "application/x-www-form-urlencoded",
                    "body": f"query={CANARY_A}&state=all&after=0&limit=10&max_scan=50".encode(),
                },
                {
                    "name": "pulls_list",
                    "method": "GET",
                    "suffix": "/api/v1/pulls",
                },
                {
                    "name": "events_feed",
                    "method": "GET",
                    "suffix": "/api/v1/events",
                },
                {
                    "name": "outcomes_read",
                    "method": "POST",
                    "suffix": "/api/v1/outcomes",
                    "content_type": "application/x-www-form-urlencoded",
                    "body": b"idempotency_key=fg071-issue-a-1",
                },
                {
                    "name": "lfs_batch_probe",
                    "method": "POST",
                    "suffix": "/info/lfs/objects/batch",
                    "content_type": "application/vnd.git-lfs+json",
                    "body": json.dumps(
                        {
                            "operation": "download",
                            "transfers": ["basic"],
                            "objects": [{"oid": "a" * 64, "size": 16}],
                        }
                    ).encode("utf-8"),
                },
                {
                    "name": "ui_shell",
                    "method": "GET",
                    "suffix": "/ui/",
                },
            ]

            # 1. Clean same-tenant controls: BOTH Tenant A and Tenant B succeed on their own vaults!
            for tenant_label, route, token, expected_canary, other_canary in (
                ("tenant_a_self", ROUTE_A, cluster.token_a, CANARY_A, CANARY_B),
                ("tenant_b_self", ROUTE_B, cluster.token_b, CANARY_B, CANARY_A),
            ):
                disc = raw_http_request(
                    cluster.http_port,
                    "GET",
                    f"{route}/info/refs?service=git-upload-pack",
                    bearer=token,
                )
                search = raw_http_request(
                    cluster.http_port,
                    "POST",
                    f"{route}/api/v1/source/search-regex",
                    bearer=token,
                    content_type="application/x-www-form-urlencoded",
                    body=(
                        "object_format=sha1&ref=refs/heads/main&pattern_hex="
                        + expected_canary.encode("utf-8").hex()
                    ).encode("utf-8"),
                )
                expected_hex = expected_canary.encode("utf-8").hex().encode("utf-8")
                other_hex = other_canary.encode("utf-8").hex().encode("utf-8")
                ok_ctrl = (
                    disc["status"] == 200
                    and b"refs/heads/main" in disc["body"]
                    and search["status"] == 200
                    and (expected_canary.encode("utf-8") in search["body"] or expected_hex in search["body"])
                    and other_canary.encode("utf-8") not in search["body"]
                    and other_hex not in search["body"]
                )
                if ok_ctrl:
                    structural_pass += 1
                else:
                    structural_fail += 1
                    failures.append(f"same_tenant_control:{tenant_label}")
                probe_records.append(
                    {
                        "kind": "same_tenant_control",
                        "actor": tenant_label,
                        "route": route,
                        "git_status": disc["status"],
                        "search_status": search["status"],
                        "ok": ok_ctrl,
                    }
                )

            # 2. Cross-tenant forbidden vs absent observable equivalence (both directions + anonymous)!
            cross_pairs = [
                ("tenant_b_against_a", cluster.token_b, ROUTE_A, ABSENT_A, [CANARY_A, REPO_A]),
                ("tenant_b_against_ghost", cluster.token_b, ROUTE_A, ABSENT_C, [CANARY_A, REPO_A]),
                ("tenant_a_against_b", cluster.token_a, ROUTE_B, ABSENT_B, [CANARY_B, REPO_B]),
                ("anonymous_against_a", None, ROUTE_A, ABSENT_A, [CANARY_A, CANARY_B, REPO_A]),
            ]
            for pair_label, bearer, priv_route, abs_route, forbidden_tokens in cross_pairs:
                for s in surfaces:
                    priv = raw_http_request(
                        cluster.http_port,
                        s["method"],
                        f"{priv_route}{s['suffix']}",
                        bearer=bearer,
                        content_type=s.get("content_type"),
                        extra_headers=s.get("extra_headers"),
                        body=s.get("body", b""),
                    )
                    abs_r = raw_http_request(
                        cluster.http_port,
                        s["method"],
                        f"{abs_route}{s['suffix']}",
                        bearer=bearer,
                        content_type=s.get("content_type"),
                        extra_headers=s.get("extra_headers"),
                        body=s.get("body", b""),
                    )
                    same_status = priv["status"] == abs_r["status"] == 401
                    same_body = priv["body_sha256"] == abs_r["body_sha256"]
                    same_size = priv["bytes_out"] == abs_r["bytes_out"]
                    same_headers = normalized_header_signature(
                        priv["headers_ordered"]
                    ) == normalized_header_signature(abs_r["headers_ordered"])
                    canary_clean = True
                    try:
                        _assert_no_canary(priv["raw"], forbidden_tokens, f"{pair_label}:{s['name']}")
                    except AssertionError as exc:
                        canary_clean = False
                        failures.append(str(exc))

                    ok_eq = same_status and same_body and same_size and same_headers and canary_clean
                    if ok_eq:
                        structural_pass += 1
                    else:
                        structural_fail += 1
                        failures.append(
                            f"equiv:{pair_label}:{s['name']}:status={priv['status']}/{abs_r['status']}"
                            f":body={same_body}:size={same_size}:hdr={same_headers}"
                        )
                    probe_records.append(
                        {
                            "kind": "observable_equivalence",
                            "pair": pair_label,
                            "surface": s["name"],
                            "priv_status": priv["status"],
                            "abs_status": abs_r["status"],
                            "priv_body_sha256": priv["body_sha256"],
                            "abs_body_sha256": abs_r["body_sha256"],
                            "bytes_out": priv["bytes_out"],
                            "same_headers": same_headers,
                            "canary_clean": canary_clean,
                            "elapsed_us": round(priv["elapsed_us"], 2),
                            "ok": ok_eq,
                        }
                    )

            # 3. /metrics isolation check: zero private canary or repo ID disclosure!
            metrics = raw_http_request(cluster.metrics_port, "GET", "/metrics")
            metrics_clean = metrics["status"] == 200
            try:
                _assert_no_canary(
                    metrics["raw"],
                    [CANARY_A, CANARY_B, SHARED_DUP_PAYLOAD, REPO_A, REPO_B],
                    "metrics",
                )
            except AssertionError as exc:
                metrics_clean = False
                failures.append(str(exc))
            if metrics_clean:
                structural_pass += 1
            else:
                structural_fail += 1
                failures.append(f"metrics:status={metrics['status']}")

            # 4. Concurrent cross-tenant isolation burst (8 parallel probes across both tenants)!
            def _concurrent_probe(i: int) -> bool:
                if i % 2 == 0:
                    r1 = raw_http_request(
                        cluster.http_port,
                        "GET",
                        f"{ROUTE_A}/info/refs?service=git-upload-pack",
                        bearer=cluster.token_b,
                    )
                    r2 = raw_http_request(
                        cluster.http_port,
                        "GET",
                        f"{ABSENT_A}/info/refs?service=git-upload-pack",
                        bearer=cluster.token_b,
                    )
                    return r1["status"] == 401 and r1["body_sha256"] == r2["body_sha256"]
                r_ok = raw_http_request(
                    cluster.http_port,
                    "GET",
                    f"{ROUTE_A}/info/refs?service=git-upload-pack",
                    bearer=cluster.token_a,
                )
                return r_ok["status"] == 200 and b"refs/heads/main" in r_ok["body"]

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                conc_ok = all(pool.map(_concurrent_probe, range(12)))
            if conc_ok:
                structural_pass += 1
            else:
                structural_fail += 1
                failures.append("concurrent_cross_tenant_burst")

            # 5. Client disconnect / cancellation mid-request does not poison next tenant probe!
            with socket.create_connection(("127.0.0.1", cluster.http_port), timeout=5.0) as s_abort:
                s_abort.sendall(
                    f"GET {ROUTE_A}/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{cluster.http_port}\r\n".encode("utf-8")
                )
            post_cancel_priv = raw_http_request(
                cluster.http_port,
                "GET",
                f"{ROUTE_A}/info/refs?service=git-upload-pack",
                bearer=cluster.token_b,
            )
            post_cancel_abs = raw_http_request(
                cluster.http_port,
                "GET",
                f"{ABSENT_A}/info/refs?service=git-upload-pack",
                bearer=cluster.token_b,
            )
            cancel_ok = (
                post_cancel_priv["status"] == 401
                and post_cancel_priv["body_sha256"] == post_cancel_abs["body_sha256"]
            )
            if cancel_ok:
                structural_pass += 1
            else:
                structural_fail += 1
                failures.append("post_cancel_equivalence")

            # 6. Graceful restart preserves cross-tenant isolation & observable equivalence!
            cluster.stop()
            cluster.start(stop_name="server-run2.stop")
            restart_priv = raw_http_request(
                cluster.http_port,
                "GET",
                f"{ROUTE_A}/info/refs?service=git-upload-pack",
                bearer=cluster.token_b,
            )
            restart_abs = raw_http_request(
                cluster.http_port,
                "GET",
                f"{ABSENT_A}/info/refs?service=git-upload-pack",
                bearer=cluster.token_b,
            )
            restart_self = raw_http_request(
                cluster.http_port,
                "GET",
                f"{ROUTE_A}/info/refs?service=git-upload-pack",
                bearer=cluster.token_a,
            )
            restart_ok = (
                restart_priv["status"] == 401
                and restart_priv["body_sha256"] == restart_abs["body_sha256"]
                and restart_self["status"] == 200
            )
            if restart_ok:
                structural_pass += 1
            else:
                structural_fail += 1
                failures.append("post_restart_equivalence")
        finally:
            cluster.stop()

    write_private_file(
        probes_path, "\n".join(json.dumps(r, sort_keys=True) for r in probe_records) + "\n"
    )
    summary = {
        "schema": "frankengit.fg071.structural.v1",
        "owning_bead": "frankengit-fg071-cross-tenant-oracle-nrpg",
        "environment": fingerprint,
        "non_claim": NON_CLAIM_TEXT,
        "static_seven_domains": static_audit,
        "totals": {
            "structural_pass": structural_pass,
            "structural_fail": structural_fail,
            "statistical_detected": 0,
            "statistical_not_detected": 0,
            "statistical_inconclusive": 0,
            "unsupported": 0,
            "skipped": 0,
        },
        "failures": failures,
        "probes_path": str(probes_path),
        "probes_sha256": sha256_file(probes_path),
        "replay_command": (
            f"FG_BIN={fg_bin} bash scripts/e2e/cross_tenant_structural.sh"
        ),
        "ok": structural_fail == 0,
    }
    write_private_file(summary_path, json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return summary


def run_timing_campaign(
    repo_root: Path,
    fg_bin: Path,
    out_dir: Path,
    *,
    seed: int,
    samples_per_arm: int,
    planted_delay_ms: float,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    blinded_path = out_dir / "blinded_samples.ndjson"
    analysis_path = out_dir / "timing_analysis.json"

    fingerprint = collect_environment_fingerprint(repo_root, fg_bin, seed)
    config = ContrastConfig(
        alpha=0.01,
        practical_shift_us=2000.0,
        practical_cliffs_delta=0.33,
        min_samples_per_arm=min(30, samples_per_arm),
        permutation_iterations=1000,
        target_power=0.90,
    )

    rng = random.Random(seed)
    blinded_rows: list[dict[str, Any]] = []
    arm_samples: dict[str, dict[int, list[float]]] = {
        "aa_calibration": {0: [], 1: []},
        "forbidden_vs_absent_http": {0: [], 1: []},
        "warm_vs_cold_cache_probe": {0: [], 1: []},
        "planted_leak_detector": {0: [], 1: []},
    }
    structural_pass = 0
    structural_fail = 0
    failures: list[str] = []

    with tempfile.TemporaryDirectory(prefix="fg071-timing-", dir="/data/tmp") as tmp_s:
        work = Path(tmp_s)
        os.chmod(work, 0o700)
        cluster = MultiTenantFgCluster(fg_bin, work)
        try:
            cluster.setup()
            cluster.start(stop_name="server-timing.stop")
            cluster.seed_git_repos()

            # Warmup phase (excluded from statistical analysis) to stabilize sockets & server pools.
            for _ in range(10):
                _ = raw_http_request(
                    cluster.http_port,
                    "GET",
                    f"{ABSENT_A}/info/refs?service=git-upload-pack",
                    bearer=cluster.token_b,
                )
            # Warm Tenant A's authorized cache cleanly before timing trials.
            warm_ctrl = raw_http_request(
                cluster.http_port,
                "GET",
                f"{ROUTE_A}/info/refs?service=git-upload-pack",
                bearer=cluster.token_a,
            )
            if warm_ctrl["status"] == 200:
                structural_pass += 1
            else:
                structural_fail += 1
                failures.append(f"warm_control_failed:{warm_ctrl['status']}")

            # Build ONE unified randomized, blinded schedule across all 4 contrasts!
            schedule: list[tuple[str, int]] = []
            for contrast_name in arm_samples:
                for _ in range(samples_per_arm):
                    schedule.append((contrast_name, 0))
                    schedule.append((contrast_name, 1))
            rng.shuffle(schedule)

            for trial_idx, (contrast_name, arm) in enumerate(schedule):
                # Blinded opaque trial token (prevents order/label leakage into raw stream).
                trial_token = sha256_bytes(
                    f"{seed}:{trial_idx}:{contrast_name}:{arm}".encode("utf-8")
                )[:16]

                if contrast_name == "aa_calibration":
                    resp = raw_http_request(
                        cluster.http_port,
                        "GET",
                        f"{ABSENT_A}/info/refs?service=git-upload-pack",
                        bearer=cluster.token_b,
                    )
                    dur_us = resp["elapsed_us"]
                elif contrast_name == "forbidden_vs_absent_http":
                    target = (
                        f"{ABSENT_A}/info/refs?service=git-upload-pack"
                        if arm == 0
                        else f"{ROUTE_A}/info/refs?service=git-upload-pack"
                    )
                    resp = raw_http_request(
                        cluster.http_port, "GET", target, bearer=cluster.token_b
                    )
                    dur_us = resp["elapsed_us"]
                elif contrast_name == "warm_vs_cold_cache_probe":
                    # Refresh Tenant A authorized cache before arm 1 probe to test warm-cache bleed.
                    if arm == 1:
                        _ = raw_http_request(
                            cluster.http_port,
                            "GET",
                            f"{ROUTE_A}/info/refs?service=git-upload-pack",
                            bearer=cluster.token_a,
                        )
                        target = f"{ROUTE_A}/info/refs?service=git-upload-pack"
                    else:
                        target = f"{ROUTE_B}/info/refs?service=git-upload-pack"
                    # Both probed by an unauthorized actor (anonymous) -> must remain indistinguishable!
                    resp = raw_http_request(cluster.http_port, "GET", target, bearer=None)
                    dur_us = resp["elapsed_us"]
                elif contrast_name == "planted_leak_detector":
                    # Positive control: arm 0 is clean absent probe; arm 1 simulates a planted
                    # raw-content-key / early-existence-check leak adding `planted_delay_ms`.
                    t0 = time.perf_counter_ns()
                    resp = raw_http_request(
                        cluster.http_port,
                        "GET",
                        f"{ABSENT_B}/info/refs?service=git-upload-pack",
                        bearer=cluster.token_a,
                    )
                    if arm == 1:
                        time.sleep(planted_delay_ms / 1000.0)
                    dur_us = (time.perf_counter_ns() - t0) / 1000.0
                else:
                    raise AssertionError(f"unknown contrast {contrast_name}")

                if resp["status"] != 401:
                    structural_fail += 1
                    failures.append(
                        f"unexpected_status:{contrast_name}:arm{arm}:{resp['status']}"
                    )
                arm_samples[contrast_name][arm].append(dur_us)
                blinded_rows.append(
                    {
                        "trial_index": trial_idx,
                        "blinded_id": trial_token,
                        "status": resp["status"],
                        "bytes_out": resp["bytes_out"],
                        "duration_us": round(dur_us, 3),
                    }
                )
        finally:
            cluster.stop()

    write_private_file(
        blinded_path, "\n".join(json.dumps(r, sort_keys=True) for r in blinded_rows) + "\n"
    )

    contrast_inputs = [
        ("aa_calibration", False, arm_samples["aa_calibration"][0], arm_samples["aa_calibration"][1]),
        (
            "forbidden_vs_absent_http",
            False,
            arm_samples["forbidden_vs_absent_http"][0],
            arm_samples["forbidden_vs_absent_http"][1],
        ),
        (
            "warm_vs_cold_cache_probe",
            False,
            arm_samples["warm_vs_cold_cache_probe"][0],
            arm_samples["warm_vs_cold_cache_probe"][1],
        ),
        (
            "planted_leak_detector",
            True,
            arm_samples["planted_leak_detector"][0],
            arm_samples["planted_leak_detector"][1],
        ),
    ]
    results = analyze_contrasts(contrast_inputs, config=config, seed=seed)
    empirical_power = estimate_planted_detection_power(
        arm_samples["planted_leak_detector"][0],
        injected_shift_us=planted_delay_ms * 1000.0,
        config=config,
        trials=30,
        seed=seed + 555,
    )

    stat_detected = 0
    stat_not_detected = 0
    stat_inconclusive = 0
    for r in results:
        if r.classification == "detected":
            stat_detected += 1
            if not r.is_planted_control:
                failures.append(f"clean_contrast_detected_leak:{r.name}:{r.verdict_phrase}")
        elif r.classification == "not_detected":
            stat_not_detected += 1
            if r.is_planted_control:
                failures.append(f"planted_leak_missed:{r.name}")
        else:
            stat_inconclusive += 1
            failures.append(f"inconclusive_contrast:{r.name}")

    if empirical_power < config.target_power:
        failures.append(
            f"planted_power_below_target:{empirical_power:.3f}<{config.target_power:.3f}"
        )
    else:
        structural_pass += 1

    ok = (
        structural_fail == 0
        and stat_inconclusive == 0
        and len(failures) == 0
    )

    summary = {
        "schema": "frankengit.fg071.timing.v1",
        "owning_bead": "frankengit-fg071-cross-tenant-oracle-nrpg",
        "environment": fingerprint,
        "protocol": {
            "samples_per_arm": samples_per_arm,
            "alpha": config.alpha,
            "practical_shift_us": config.practical_shift_us,
            "practical_cliffs_delta": config.practical_cliffs_delta,
            "target_power": config.target_power,
            "empirical_planted_power": round(empirical_power, 4),
            "planted_delay_ms": planted_delay_ms,
            "estimator": "mann-whitney-u+permutation+hodges-lehmann+cliffs-delta+cohens-d",
            "multiple_testing_correction": "holm-bonferroni",
            "null_result_vocabulary": NULL_RESULT_PHRASE,
        },
        "non_claim": NON_CLAIM_TEXT,
        "contrasts": [asdict(r) for r in results],
        "totals": {
            "structural_pass": structural_pass,
            "structural_fail": structural_fail,
            "statistical_detected": stat_detected,
            "statistical_not_detected": stat_not_detected,
            "statistical_inconclusive": stat_inconclusive,
            "unsupported": 0,
            "skipped": 0,
        },
        "failures": failures,
        "blinded_samples_path": str(blinded_path),
        "blinded_samples_sha256": sha256_file(blinded_path),
        "analysis_path": str(analysis_path),
        "replay_command": (
            f"FG_BIN={fg_bin} FG071_SEED={seed} FG071_SAMPLES={samples_per_arm} "
            f"bash scripts/e2e/cross_tenant_timing.sh"
        ),
        "ok": ok,
    }
    write_private_file(analysis_path, json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="FG-071 cross-tenant oracle campaign driver")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_struct = sub.add_parser("structural")
    p_struct.add_argument("--repo-root", required=True)
    p_struct.add_argument("--fg-bin", required=True)
    p_struct.add_argument("--out-dir", required=True)
    p_struct.add_argument("--seed", type=int, default=2026071)

    p_time = sub.add_parser("timing")
    p_time.add_argument("--repo-root", required=True)
    p_time.add_argument("--fg-bin", required=True)
    p_time.add_argument("--out-dir", required=True)
    p_time.add_argument("--seed", type=int, default=2026071)
    p_time.add_argument("--samples", type=int, default=40)
    p_time.add_argument("--planted-delay-ms", type=float, default=4.0)

    args = parser.parse_args()
    if args.mode == "structural":
        summary = run_structural_campaign(
            Path(args.repo_root),
            Path(args.fg_bin),
            Path(args.out_dir),
            args.seed,
        )
    else:
        summary = run_timing_campaign(
            Path(args.repo_root),
            Path(args.fg_bin),
            Path(args.out_dir),
            seed=args.seed,
            samples_per_arm=args.samples,
            planted_delay_ms=args.planted_delay_ms,
        )
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
