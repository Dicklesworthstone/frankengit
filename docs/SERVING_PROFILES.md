# Serving `fg serve-http` for Non-Local Access

`fg serve-http` binds numeric loopback addresses only (`127.0.0.1:<port>` or
`[::1]:<port>`) and refuses any non-loopback address at startup
(`crates/fgit-cli/src/smart_http_server.rs:474-475`:
`serve-http refuses non-loopback plaintext listeners`). `fg` does not terminate
TLS (native TLS remains open under `frankengit-root-doctrine-x2mv.4.30`).

The owner ruling on `frankengit-epic-zy8q.3` (2026-12-09), recorded in
[`SECURITY_THREAT_MODEL.md`](../SECURITY_THREAT_MODEL.md) and
[`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md),
ratifies four serving profiles for non-local access:

| Profile | Status in current `fg` | Bind address | Boundary |
| --- | --- | --- | --- |
| Profile 1: Cloudflare Tunnel to loopback | Implemented | `127.0.0.1:<port>` / `[::1]:<port>` | On-host tunnel daemon (`cloudflared`) |
| Profile 2: On-host TLS proxy to loopback | Implemented | `127.0.0.1:<port>` / `[::1]:<port>` | On-host TLS proxy (worked example below: nginx) |
| Profile 3: Authenticated trusted proxy on private interface | Implemented (`frankengit-epic-zy8q.58`, [`docs/TRUSTED_PROXY_PROFILE.md`](TRUSTED_PROXY_PROFILE.md)) | Private numeric address + `--trusted-proxy-profile` | Source CIDR + per-installation proxy credential |
| Profile 3 (isolation-only mode) | Implemented (`frankengit-epic-zy8q.58`, [`docs/TRUSTED_PROXY_PROFILE.md`](TRUSTED_PROXY_PROFILE.md)) | Private numeric address + explicit isolation-only profile | Cloud firewall / security group + mandatory startup warning |

## Rules common to every profile

1. **Client authentication passes through unchanged.**
   - Stock Git requests (`info/refs`, `git-upload-pack`, `git-receive-pack`)
     authenticate with `Authorization: Bearer <64-hex-token>` or HTTP Basic
     with the token in the password field.
   - Native APIs (`/api/v1/...`) accept explicit `Authorization: Bearer <token>`
     only; ambient Basic credentials are refused (`401`).
   - Do not strip, rewrite, or replace `Authorization` on authenticated user
     traffic. (The one exception is a deliberately public read-only mirror such
     as `frankengit.com`'s Worker in [`web/worker.js`](../web/worker.js), which
     replaces whatever the caller sent with a read-only token so no caller can
     ever escalate past read access.)
2. **Forwarded headers never convey identity or authority.**
   - In Profiles 1 and 2, `fg` ignores `X-Forwarded-User`, `X-Forwarded-Email`,
     `X-Forwarded-Groups`, `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Host`,
     `X-Forwarded-Proto`, and `Forwarded`. Forwarded identity headers are
     untrusted and never authenticate a principal, widen a scope, or establish
     the server's own origin (`crates/fgit-node/src/smart_http/server.rs:248`,
     `crates/fgit-node/src/smart_http/server.rs:1340-1361`).
   - Browser cross-site protection (`refuses_cross_site`) checks `Origin`,
     `Sec-Fetch-Site`, and `Host` strictly against the listener's own loopback
     address and the operator-configured `--trusted-origin <origin>` flag —
     never against request-supplied forwarded headers.
3. **Header-field ceiling (64 fields max).**
   - `fg`'s bounded HTTP head parser refuses any request containing more than
     64 header fields (see the explicit allowlist in
     [`web/worker.js`](../web/worker.js) lines 17–32). Edge proxies and CDNs
     that inject dozens of tracing or geo headers should filter forwarded
     request headers to the Git/HTTP set (`Accept`, `Accept-Encoding`,
     `Accept-Language`, `Authorization`, `Content-Encoding`, `Content-Length`,
     `Content-Type`, `Git-Protocol`, `Host`, `Idempotency-Key`, `Origin`,
     `Range`, `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`,
     `Transfer-Encoding`, `User-Agent`, `X-FrankenGit-Mfa-Proof`).
4. **No HTTP keep-alive reuse and no request/response buffering.**
   - `fg serve-http` closes each HTTP connection after one response
     (`Connection: close`). Configure proxies for HTTP/1.1 upstream with
     request and response buffering disabled so large `git-receive-pack` pushes
     and `git-upload-pack` clones stream without timing out or exhausting proxy
     RAM.
5. **Graceful shutdown.**
   - Run production listeners with `--continuous --stop-file <absent-path>`.
     Creating that regular file stops accepts and drains every in-flight
     request before shutting the node down.
6. **Pre-head isolation, slow-client bounds, auth failure rate limiting, and accept resilience (`frankengit-http-idle-connection-lockout-sd5kt`).**
   - Sockets that have not yet transmitted a complete HTTP request head are held
     in a non-blocking pre-head pool separate from `--max-in-flight` request
     worker slots (default `4`, max `16`). Idle or slow-loris connections cannot
     occupy worker slots or lock out authenticated clients.
   - Pre-head bounds are configurable via `--head-timeout-secs` (default `10`,
     range `1..300`; expired sockets receive HTTP `408 Request Timeout`),
     `--max-pre-head-total` (default `64`, range `1..4096`), and
     `--max-pre-head-per-peer` (default `8`, range `1..512`). When a pre-head
     bound is reached, the oldest pre-head socket is closed and counted so new
     clients are still admitted. Under `--trusted-proxy-profile` (where all
     forwarded connections arrive from the proxy's address), the per-peer bound
     is bypassed while `--max-pre-head-total` remains enforced.
   - `--max-pre-head-total` also limits the complete requests that wait for a
     worker, separately from the incomplete ones. The server therefore holds at
     most twice this number less one, plus one per worker: 131 connections
     with the defaults. Allow the process more file descriptors than that. Further
     clients wait in the kernel's queue and are not turned away.
   - Once a complete HTTP head is received within `--head-timeout-secs`, any
     request body (such as a large `git-receive-pack` push over a slow link) is
     governed by `--session-timeout-secs` (default `300`) and dynamic session
     extensions, never cut short by the head deadline.
   - `--auth-failure-limit` (default `32`, range `1..10000`) within
     `--auth-failure-window-secs` (default `60`, range `1..3600`) rate-limits
     refused credentials per peer address with HTTP `429 Too Many Requests` and
     `Retry-After`. Requests without credentials (such as Git's initial probe)
     are never counted, and per-peer auth limiting is disabled behind
     `--trusted-proxy-profile` where peers share one source IP.
   - Transient `accept()` errors (`ConnectionAborted`, `EMFILE`, `ENFILE`,
     `ENOBUFS`, `ENOMEM`, `EPROTO`) back off and increment metrics instead of
     terminating the HTTP, metrics, receive-session, SSH, or raw git-daemon
     listeners; permanent socket errors still stop the listener with a typed
     reason.
   - Prometheus metrics exposed on `--metrics-address`:
     `frankengit_http_head_timeouts_total`,
     `frankengit_http_pre_request_refusals_total`,
     `frankengit_http_transient_accept_errors_total`, and
     `frankengit_http_auth_rate_limited_total`.

---

## Profile 1: Cloudflare Tunnel to loopback

Implemented today. This is the profile `frankengit.com` uses for its live
read-only mirror (`web/worker.js:4-7`).

- **Bind address:** `127.0.0.1:<port>` (or `[::1]:<port>`).
- **What the tunnel / edge must do:**
  - Run `cloudflared` on the same host as `fg`, forwarding the tunnel ingress
    to `http://127.0.0.1:<port>`.
  - Terminate TLS at Cloudflare's edge and reject plaintext HTTP or redirect it
    to HTTPS (`308`).
  - Pass `--trusted-origin https://<public-hostname>` to `fg serve-http` so
    browser mutations from the public origin satisfy cross-site checks.
  - Preserve `Authorization` unchanged for authenticated Git and native API
    traffic, and keep total forwarded request headers at or below 64 fields.
  - For a public read-only showcase mirror (the `web/worker.js` pattern), a
    Worker may overwrite `Authorization` with a single read-only credential and
    strip all headers outside the bounded allowlist.
- **Headers `fg` ignores:** `CF-Connecting-IP`, `CF-IPCountry`, `CF-Ray`,
  `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `Forwarded`, and
  any identity header. `fg` authorizes strictly from its own credentials file
  and checks browser `Origin`/`Host` against `--trusted-origin`.
- **Large clones: pack preparation.** Cloudflare's edge ends a request with
  HTTP 524 when the origin sends no response within 100 seconds, and a proxy
  with an idle timeout cuts a response that stalls. Since 0f07fa922
  (frankengit-bqhn), `fg` sends upload-pack keepalives while it prepares a
  selected pack, the way upstream Git's `uploadpack.keepAlive` does: once
  preparation outlasts `--upload-keepalive-secs` (default 5, zero disables),
  the negotiation reply goes out and an empty sideband packet follows every
  interval until the pack is ready. Measured on 2026-12-10 with stock Git
  2.54.0 cloning a 69,155-object repository (8,288 MiB expanded) through a
  local proxy that cuts any connection idle for 60 s:
  - with the default, the clone completed in 260 s, `git fsck` clean, with no
    gap longer than 5.1 s on the fetch connection;
  - with `--upload-keepalive-secs 0`, the proxy cut the fetch at 60 s before
    any byte, and git failed with `RPC failed; curl 52 Empty reply from server`;
  - a refusal after keepalives began reached git as `remote: <cause>`, not as
    a silent disconnect (here the 15 s database budget ended preparation:
    with `--session-secs-per-mib 0` the selected pack earns no extension of
    that budget);
  - when the client was killed at 40 s, `fg` stopped preparing at its next
    keepalive write and drained in 2.7 s; with keepalives off it noticed only
    when the pack was ready, 198 s later.

  These runs used a local idle-timeout proxy, not Cloudflare itself.
- **Limit: large clones, discovery.** Keepalives start after negotiation. The
  ref advertisement and the visible-graph proof before it send nothing until
  they finish (9.8 to 20 s for the repository above), so a repository whose
  discovery outlasts the edge's 100 s still fails through this profile
  (frankengit-bwhf). For such repositories, serve clients a shallow clone
  (`git clone --depth 1`) or use Profile 2 with a long `proxy_read_timeout`,
  as in its worked example.

### Worked example (Profile 1)

1. Start `fg serve-http` bound to loopback (single-repository mode shown; for
   multi-repository deployments see
   [`docs/MULTI_REPOSITORY_HTTP.md`](MULTI_REPOSITORY_HTTP.md)):

   ```bash
   frankengit serve-http /var/lib/frankengit/node \
     11111111111111111111111111111111 \
     22222222222222222222222222222222 \
     127.0.0.1:8787 \
     --trusted-local \
     --credentials-file /etc/frankengit/credentials \
     --allow-receive --allow-source \
     --trusted-origin https://git.example.com \
     --continuous --stop-file /run/frankengit/stop
   ```

2. Configure `/etc/cloudflared/config.yml` on the same host:

   ```yaml
   tunnel: <tunnel-uuid>
   credentials-file: /etc/cloudflared/<tunnel-uuid>.json
   ingress:
     - hostname: git.example.com
       service: http://127.0.0.1:8787
       originRequest:
         httpHostHeader: git.example.com
         disableChunkedEncoding: false
     - service: http_status:404
   ```

3. Verify with stock Git. Because the documented listener requires credentials,
   supply the bearer token via `http.extraHeader` (or let `git` prompt for any
   username and the 64-hex token as the password):

   ```bash
   git -c "http.extraHeader=Authorization: Bearer <64-hex-token>" \
     ls-remote https://git.example.com/22222222222222222222222222222222.git
   ```

   *(Note: Profile 1's tunnel config above is validated offline via
   `cloudflared tunnel ingress validate` and `cloudflared tunnel ingress rule`
   plus a direct loopback hop against `fg serve-http`; live Cloudflare-hosted
   tunnels such as `frankengit.com` use remotely managed tunnel ingress.)*

---

## Profile 2: On-host TLS proxy forwarding to loopback

Implemented today. Suitable for bare-metal hosts, single VMs, and cloud VMs
placed behind an L4 TCP load balancer (which passes TLS through to the on-host
proxy) or an L7 load balancer that re-encrypts TLS to the on-host proxy.

- **Bind address:** `127.0.0.1:<port>` (or `[::1]:<port>`). The host firewall
  exposes only TCP `443` (and optionally `80` solely for ACME/HTTPS redirect)
  on the external interface; `<port>` is reachable only on loopback.
- **What the on-host proxy must do:**
  - Terminate TLS with a valid certificate for `<public-hostname>`.
  - Forward requests over HTTP/1.1 to `http://127.0.0.1:<port>`.
  - Forward `Authorization` unchanged so client Bearer or Basic tokens reach
    `fg` intact.
  - Set `Host` to `<public-hostname>` (matching `--trusted-origin`) or to the
    loopback bind address, and pass `Origin` and `Sec-Fetch-Site` through
    unchanged.
  - Disable request and response buffering so large Git packs stream
    end-to-end without exceeding proxy memory limits or breaking `probe_rpc`
    (`0000`) / chunked `git-receive-pack` uploads.
  - Keep forwarded header count at or below 64 fields.
- **Headers `fg` ignores:** `X-Forwarded-For`, `X-Real-IP`,
  `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-User`, `Forwarded`.
  The proxy may log them locally for access auditing, but `fg` never reads them
  for authentication or origin authorization.

### Worked example (Profile 2 — nginx)

Start `fg serve-http` on `127.0.0.1:8787` with
`--trusted-origin https://git.example.com` (same command as Profile 1), and
configure an nginx TLS server block:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name git.example.com;

    ssl_certificate     /etc/letsencrypt/live/git.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/git.example.com/privkey.pem;

    client_max_body_size 0;

    location / {
        proxy_http_version 1.1;
        proxy_set_header Connection "close";
        proxy_set_header Host $http_host;
        proxy_set_header Authorization $http_authorization;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_pass http://127.0.0.1:8787;
    }
}
```

Verify against the nginx TLS endpoint with stock Git (using the bearer header
or interactive Basic auth with any username and the token as password):

```bash
git -c "http.extraHeader=Authorization: Bearer <64-hex-token>" \
  ls-remote https://git.example.com/22222222222222222222222222222222.git
```

---

## Profile 3: Private-interface listener behind an authenticated trusted proxy

Implemented in `frankengit-epic-zy8q.58`; see
[`docs/TRUSTED_PROXY_PROFILE.md`](TRUSTED_PROXY_PROFILE.md) for the full
profile file syntax, secret rotation procedure, structured log schema, and
non-claims. Without `--trusted-proxy-profile`, `fg serve-http` still refuses
every non-loopback bind address with
`serve-http refuses non-loopback plaintext listeners`.

Operators running behind a cloud load balancer that terminates TLS and connects
over a private network interface start
`fg serve-http <private-numeric-address> --trusted-proxy-profile <file>` (in
either single-repository or `--repositories-file` catalog mode):

- **Bind address:** exact private numeric IP and port named inside the private
  profile file (`0600`, regular file, single link, no final symlink, bounded size).
- **What the proxy must do:**
  - Originate connections from one of the declared proxy source CIDR ranges.
  - Inject the declared per-installation proxy credential header on every
    forwarded request (stripping any client-supplied value first).
  - Forward client `Authorization` unchanged so client bearer/basic tokens
    still authenticate to `fg`.
- **Checks in `fg`:**
  1. Source-CIDR check at `accept` before reading a single request byte.
  2. Constant-time digest comparison of the proxy credential header before any
     cross-site check, routing, or repository authentication.
- **Headers honoured vs ignored:** `X-Forwarded-Proto` and the `proto`/`host`
  fields of `Forwarded` are honoured for origin checks and operator logs **only**
  after both proxy checks succeed. Identity headers (`X-Forwarded-User`, etc.)
  remain ignored and never authenticate.
- **Credential rotation:** atomic rename of the secret file, re-read per
  request with fail-closed behaviour on missing or invalid replacements.

---

## Profile 3 (isolation-only mode)

Implemented in `frankengit-epic-zy8q.58` and ratified in
[`SECURITY_THREAT_MODEL.md`](../SECURITY_THREAT_MODEL.md) §7.5 under
`frankengit-epic-zy8q.3` and `frankengit-epic-zy8q.78`. See
[`docs/TRUSTED_PROXY_PROFILE.md`](TRUSTED_PROXY_PROFILE.md) for the exact
`mode=isolation_only` profile syntax.

Where a cloud load balancer cannot inject a per-installation proxy credential
header, the 2026-12-09 ruling permits an explicit isolation-only mode inside
`--trusted-proxy-profile <file>` **only** when all four mandatory controls
hold together:

1. The cloud firewall or security group admits the `fg` listening port **only**
   from the load balancer's private source addresses; no other host in the VPC
   or private subnet may reach the port directly.
2. `fg` logs at startup, at warn level, that the proxy hop is unauthenticated
   and that the boundary is network isolation.
3. `fg` trusts **no** forwarded header for identity or authorization: only
   `fg`'s own bearer/basic tokens and signature-verified edge assertions
   authenticate, while forwarded headers serve logs and origin checks only.
4. The private-network direct-reach threat and these mitigations remain
   recorded in [`SECURITY_THREAT_MODEL.md`](../SECURITY_THREAT_MODEL.md).

Any mode not explicitly ratified by the owner ruling refuses to start.

## Related documents

- [`docs/TRUSTED_PROXY_PROFILE.md`](TRUSTED_PROXY_PROFILE.md) — Profile 3
  authenticated trusted-proxy and isolation-only contract, rotation, and logs.
- [`SECURITY_THREAT_MODEL.md`](../SECURITY_THREAT_MODEL.md) — threat model and
  Profile 3 isolation-only controls.
- [`docs/MULTI_REPOSITORY_HTTP.md`](MULTI_REPOSITORY_HTTP.md) — catalog mode
  (`--repositories-file`) on loopback.
- [`docs/HTTP_SERVICE_LIFETIME.md`](HTTP_SERVICE_LIFETIME.md) — continuous
  serving and `--stop-file` draining.
- [`docs/SMART_HTTP_STOCK_RECEIVE.md`](SMART_HTTP_STOCK_RECEIVE.md) — stock Git
  Smart HTTP push session contract.
