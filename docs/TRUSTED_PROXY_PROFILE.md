# Trusted-Proxy Serving Profile (`--trusted-proxy-profile`)

- **Bead:** `frankengit-epic-zy8q.58`
- **Owner ruling:** `frankengit-epic-zy8q.3` (2026-12-09), recorded in [`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md) §8.1 and [`SECURITY_THREAT_MODEL.md`](../SECURITY_THREAT_MODEL.md) §7.5
- **TLS posture:** `fg` terminates no TLS under this profile (native TLS remains open under `frankengit-root-doctrine-x2mv.4.30`). The external load balancer or reverse proxy terminates TLS and forwards HTTP over a private network hop to `fg serve-http`.
- **Supported modes:** both single-repository `fg serve-http <storage-root> <tenant> <repo> <private-addr> --trusted-proxy-profile <file>` and catalog `fg serve-http <private-addr> --trusted-local --repositories-file <catalog> --trusted-proxy-profile <file>` (including live catalog reloads).

## 1. Security Boundary and Private-Hop Threat

Without `--trusted-proxy-profile`, `fg serve-http` binds numeric loopback addresses only (`127.0.0.1` / `[::1]`) and refuses non-loopback listeners unchanged.

With `--trusted-proxy-profile <file>`, `fg serve-http` accepts a private numeric bind address (RFC 1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`; RFC 6598 `100.64.0.0/10`; IPv4 link-local `169.254.0.0/16`; IPv6 ULA `fc00::/7` and link-local `fe80::/10`; or loopback). Unspecified (`0.0.0.0`, `::`), multicast, broadcast, and globally routable public IPs are always refused at startup.

**Important:** the private hop between the load balancer and `fg` is **plaintext HTTP** and carries client `Authorization` tokens (`Bearer` / Git `Basic` token passwords). Other hosts inside the private network remain in the threat model ([`SECURITY_THREAT_MODEL.md`](../SECURITY_THREAT_MODEL.md) §7.5). This profile defends that hop by:

1. **Stage 1 (`accept`):** checking the accepted peer's IP address (with IPv4-mapped IPv6 `::ffff:a.b.c.d` normalized to IPv4) against the bounded `allow_cidr` allowlist **before reading a single request byte**. Out-of-range connections are immediately closed without spawning a worker or inspecting any header.
2. **Stage 2 (`proxy_auth`):** in `authenticated_proxy` mode, verifying a per-installation proxy credential header in constant time (`fgit_crypto::verify_mac` over SHA-256) **before cross-site checks, `/metrics`, discovery, route lookup, or repository authentication**. Any missing, duplicate, mismatched, or unavailable secret refuses with non-disclosing HTTP `403 Forbidden` (no `WWW-Authenticate`, no route hint).
3. **Origin-only forwarded headers:** `X-Forwarded-Proto` and the `proto`/`host` fields of RFC 7239 `Forwarded` are parsed **only** after Stage 1 and Stage 2 pass, and are used **only** for browser cross-site `Origin` checks and structured logs. Forwarded identity headers (`X-Forwarded-User`, `Remote-User`, `X-Forwarded-Email`, etc.) never authenticate; client authorization still comes strictly from `fg` credentials.

## 2. Profile File Format (`frankengit-trusted-proxy-profile-v1`)

Both the profile file and any referenced `proxy_secret_file` must satisfy strict private-file rules:

- regular file (not a directory, FIFO, socket, or device);
- owner-only permissions (`mode & 0o077 == 0`, e.g., `0600` or `0400`);
- single hard link (`nlink == 1`);
- no final symlink (`O_NOFOLLOW` + `(dev, ino)` identity check);
- bounded size (`<= 16 KiB` for profile files, `<= 1 KiB` for secret files).

### Mode 1: `authenticated_proxy` (recommended)

```text
frankengit-trusted-proxy-profile-v1
mode=authenticated_proxy
bind=10.0.1.12:8443
allow_cidr=10.0.0.0/24
allow_cidr=fd00:1234::/64
proxy_header=X-FrankenGit-Proxy-Auth
proxy_secret_file=/etc/frankengit/proxy-secret.sha256
forwarded_headers=proto_and_host
```

The secret file `/etc/frankengit/proxy-secret.sha256` (`0600`, `nlink == 1`) holds one line containing the SHA-256 digest of the secret string injected by the proxy:

```text
sha256:<64-lowercase-hex-sha256-of-proxy-secret>
```

The proxy must strip any client-supplied `proxy_header` value before injecting its own secret header, and forward client `Authorization` unchanged.

- `allow_cidr`: 1 to 64 IPv4 or IPv6 CIDR entries; `/0` wildcards and host bits set outside the prefix are refused. IPv4-mapped IPv6 prefixes (`::ffff:10.0.0.0/104`) normalize to IPv4.
- `proxy_header`: 1..=64 ASCII HTTP token bytes; may not alias reserved headers (`Authorization`, `Host`, `Origin`, `Forwarded`, `X-Forwarded-*`, `Cookie`, etc.).
- `proxy_secret_file` (recommended for zero-downtime rotation) or `proxy_secret_sha256` (inline 64-hex digest, mutually exclusive with `proxy_secret_file`).
- `forwarded_headers`: `proto_and_host` or `ignore`.

### Mode 2: `isolation_only` (load balancers unable to inject a request header)

```text
frankengit-trusted-proxy-profile-v1
mode=isolation_only
bind=10.0.1.12:8443
allow_cidr=10.0.0.0/24
forwarded_headers=proto_and_host
```

Ratified by `frankengit-epic-zy8q.3` **only** when all four mandatory conditions hold together:

1. The cloud firewall or security group admits the `fg` listening port only from the load balancer's private source addresses.
2. `fg` emits a `warn`-level startup log (`smart_http_trusted_proxy_warning`) stating that the proxy hop is unauthenticated and the boundary is network isolation.
3. No forwarded header is trusted for identity or authorization (forwarded headers serve origin checks and logs only).
4. The private-network direct-reach threat and mitigations remain recorded in [`SECURITY_THREAT_MODEL.md`](../SECURITY_THREAT_MODEL.md) §7.5.

Any `mode=` value other than `authenticated_proxy` or `isolation_only` refuses to start fail-closed.

## 3. Secret Rotation (No Restart, Zero Fallback)

In `authenticated_proxy` mode, `fg` re-opens and re-validates `proxy_secret_file` (or the profile file if inline `proxy_secret_sha256` is used) on **every request**:

1. Write the new `sha256:<64-hex>` file beside the active secret file with mode `0600`.
2. Atomically `rename(2)` it onto `proxy_secret_file`.
3. Subsequent requests immediately reject the old secret and accept the new secret without restarting `fg`.
4. If the replacement file is missing, unreadable, world-readable, symlinked, hard-linked, or malformed, `fg` refuses **every** request fail-closed (`credential_check="secret_error"`, `refusal_cause="proxy_secret_unavailable"`) with no fallback to any prior secret.

## 4. Structured Operator Logs and Metrics

Every trusted-proxy enforcement decision emits a single-line JSON object to `stderr` with closed fields and no secret values:

```json
{"type":"smart_http_trusted_proxy","schema_version":1,"sha":"...","listener":"10.0.1.12:8443","peer_class":"in_range","stage":"proxy_auth","credential_check":"failed","outcome":"refused","refusal_cause":"invalid_proxy_credential","forwarded_proto":null,"forwarded_host":null,"elapsed_ms":0}
```

- `peer_class`: `in_range` | `out_of_range`
- `stage`: `accept` | `proxy_auth` | `route` | `auth`
- `credential_check`: `passed` | `failed` | `missing` | `duplicate` | `secret_error` | `isolation_only` | `skipped`
- `outcome`: `pass` | `refused`
- Prometheus `/metrics` increments `frankengit_http_refusals_total{cause="proxy_refused"}` on Stage 1 accept refusals and Stage 2 proxy credential refusals.

## 5. Non-Claims and Verification

- This profile does not encrypt the proxy-to-`fg` hop; passive sniffing or active MITM on the private link requires network isolation, IPsec/WireGuard, or future native TLS (`frankengit-root-doctrine-x2mv.4.30`).
- This profile does not verify edge SSO JWTs (separate bead `frankengit-epic-zy8q.62`).
- End-to-end verification suite: `FG_BIN=/path/to/fg bash scripts/e2e/suites/transport/trusted_proxy.sh` (covers non-loopback refusal without profile, unratified-mode refusal, Stage 1 out-of-range accept refusal vs in-range twin, Stage 2 missing/wrong proxy credential refusal vs valid twin, forged identity header non-authentication, live secret rotation + corrupt replacement fail-closed, `isolation_only` startup warning, and stock `git clone` + `git push` through a reverse proxy for both SHA-1 and SHA-256 repositories).
- Licensing: FrankenGit is governed by `LicenseRef-MIT-OpenAI-Anthropic-Rider` ([`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md)); these terms are not OSI-approved.
