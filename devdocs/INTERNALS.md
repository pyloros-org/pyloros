# Internals

Implementation-level rationale and architecture details that supplement the high-level
spec in `SPEC.md`. Record design decisions and tool issues directly here.

## rustls + rcgen vs OpenSSL

Evaluated shelling out to `openssl` CLI for cert generation — it would only replace
~85 lines of rcgen code while adding a runtime system dependency, fork+exec latency
on the per-host hot path, and temp file management. Not worth the tradeoff.

## AWS SigV4: own implementation on `ring`, not `aws-sigv4`

SigV4 signing and verification live in `src/filter/sigv4.rs` on top of `ring`. The `aws-sigv4` crate (1.3.8) would replace most of it, but adds 15 crates to Cargo.lock (six `aws-smithy-*`/`aws-*` crates, a second `http`/`http-body`, `sha2`/`hmac` duplicating `ring`), so we keep our own for now. The crate handles `UNSIGNED-PAYLOAD`/streaming payload hashes, which ours doesn't, and S3's URI encoding rules, which ours may not (unverified).

## E2E Test Architecture

E2E tests exercise the full request flow: client → proxy (MITM) → upstream → response.

The proxy binds to port 0 and exposes its actual address via `bind()` /
`serve_until_shutdown()` split on `ProxyServer`.

Since CONNECT is restricted to port 443 but test upstreams run on random ports,
`TunnelHandler` supports an `upstream_port_override` that redirects forwarded
connections to the test upstream's actual port. Similarly, `upstream_tls_config`
allows injecting a `rustls::ClientConfig` that trusts the test CA (instead of webpki
roots).

These overrides are also exposed as optional config fields (`upstream_override_port`,
`upstream_tls_ca`) so that binary-level tests can exercise the real CLI binary with
`curl`.

For binary-level tests, the proxy prints its actual listening address to stderr so
tests can use `bind_address = "127.0.0.1:0"` and discover the port at runtime.

Live API tests check for OAuth credentials at `~/.claude/.credentials.json` and skip
when unavailable.

## Git Rules Implementation

Git rules are syntactic sugar over the git smart HTTP protocol endpoints. A git rule
compiles into internal URL matchers at rule load time, so there is no runtime overhead
compared to writing the raw HTTP rules by hand.

### Smart HTTP endpoint mapping

Git smart HTTP uses four endpoints per repo:

| Operation | Method | URL                                            |
|-----------|--------|------------------------------------------------|
| fetch discovery | GET | `<repo>/info/refs?service=git-upload-pack`  |
| fetch data      | POST | `<repo>/git-upload-pack`                   |
| push discovery  | GET | `<repo>/info/refs?service=git-receive-pack` |
| push data       | POST | `<repo>/git-receive-pack`                  |

A `git = "fetch"` rule expands into matchers for the first two; `git = "push"` into the
last two; `git = "*"` into all four. The `url` from the rule is used as the `<repo>`
prefix — wildcards in the URL carry through naturally (e.g.
`https://github.com/org/*` → `https://github.com/org/*/info/refs?service=git-upload-pack`).

Additionally, each git rule generates LFS endpoints:

| Operation | Method | URL | fetch | push |
|-----------|--------|-----|-------|------|
| LFS batch | POST | `<repo>/info/lfs/objects/batch` | yes (body-inspected) | yes (body-inspected) |
| Lock list | GET | `<repo>/info/lfs/locks` | yes | yes |
| Lock create | POST | `<repo>/info/lfs/locks` | no | yes |
| Lock verify | POST | `<repo>/info/lfs/locks/verify` | yes | yes |
| Lock unlock | POST | `<repo>/info/lfs/locks/*/unlock` | no | yes |

The LFS batch endpoint uses `AllowedWithLfsCheck` for body inspection of the
`operation` field. Lock endpoints are plain `Allowed` rules (no body inspection
needed). For `git = "*"`, the push superset of lock endpoints is used (via
`else if` to avoid duplicates).

### Branch restriction via pkt-line inspection

The `branches` field on push rules requires inspecting the request body of the
`POST .../git-receive-pack` request. The body format is:

```
<old-sha> <new-sha> <ref-name>\0<capabilities>\n   ← first command
<old-sha> <new-sha> <ref-name>\n                   ← subsequent commands
0000                                                ← flush packet
<...pack data...>
```

Each line is prefixed with a 4-hex-digit length (pkt-line format). The ref update
commands are plaintext and come before any binary pack data, so inspection only needs
to buffer the first few hundred bytes.

The proxy reads pkt-lines until the flush packet (`0000`), extracts the ref names from
each command, checks them against the `branches` patterns, and either blocks the entire
request or forwards it (re-sending the buffered pkt-lines followed by the remaining
body stream).

### Git protocol error responses for blocked pushes

When a push is blocked by branch restrictions, the proxy returns a proper git
`receive-pack` response instead of HTTP 451. Git clients can't display HTTP response
bodies, so HTTP 451 produces cryptic errors like "the remote end hung up unexpectedly".

The proxy generates an HTTP 200 response with `Content-Type: application/x-git-receive-pack-result`
containing:

1. The client's capabilities are extracted from the first pkt-line (`report-status` or
   `report-status-v2`, `side-band-64k`).
2. A `report-status` payload is built: `unpack ok\n` followed by `ng <ref> blocked by
   proxy policy\n` for each blocked ref, terminated by a flush packet.
3. When `side-band-64k` is negotiated, the report-status is wrapped in sideband channel 1,
   and a human-readable message is sent on channel 2 (displayed as `remote: ...`).

This matches how server-side `pre-receive` hooks report errors, so git clients display:
```
remote: pyloros: push to branch 'main' blocked by proxy policy
 ! [remote rejected] main -> main (blocked by proxy policy)
```

Both `report-status` (v1) and `report-status-v2` capabilities are recognized; the v1
response format is a valid subset of v2, so the same response works for both.

This approach only applies to branch-level blocking (`AllowedWithBranchCheck`). Endpoint-level
blocking (`FilterResult::Blocked` for git-receive-pack URLs) and plain HTTP continue to
return HTTP 451, since the proxy doesn't have the request body available to extract
capabilities.

### Git-LFS batch endpoint support

Git-LFS uses `POST {repo}/info/lfs/objects/batch` with a JSON body containing an
`"operation"` field (`"download"` or `"upload"`). Each git rule now generates an
additional compiled rule for this endpoint alongside the smart HTTP endpoint rules.

**Operation mapping**: `git = "fetch"` → `"download"`, `git = "push"` → `"upload"`,
`git = "*"` → both. This is a natural extension of how fetch/push map to smart HTTP
endpoints.

**Merged-scan for LFS rules**: Unlike branch checks (which short-circuit on first match),
LFS batch endpoint rules accumulate allowed operations across all matching rules before
checking the body. This prevents a common configuration pattern — separate `git = "fetch"`
and `git = "push"` rules for the same repo — from blocking LFS: the fetch rule's
`["download"]` and push rule's `["upload"]` merge to `["download", "upload"]`.

**Branch restrictions don't apply to LFS**: LFS blobs are content-addressed by SHA-256.
The blob itself carries no ref information — the actual ref update goes through
`git-receive-pack` where branch restrictions are already enforced. Applying branch
patterns to LFS would be meaningless and would break uploads.

**Transfer URLs are out of scope**: LFS batch responses contain transfer URLs (often on
external hosts like S3/Azure Blob) for actual object upload/download. These are opaque
to the proxy and not automatically allowed — users must add separate HTTP rules for the
transfer hosts. This is intentional: the proxy shouldn't assume which external hosts are
acceptable just because git smart HTTP access is allowed.

**Plain HTTP blocking**: Like `AllowedWithBranchCheck`, body inspection for
`AllowedWithLfsCheck` is only implemented on the HTTPS tunnel path — a deliberate
choice, not a technical limitation (a plain-HTTP body could be buffered and inspected
too). On plain HTTP it is blocked with HTTP 451 (default-deny for unverifiable
restrictions); the `body_inspection_requires_https` audit reason is named for the
current behavior, not an inherent constraint.

## Config Live-Reload

The proxy watches its config file for changes using the `notify` crate (inotify on
Linux, kqueue on macOS) and reloads when the file is modified. SIGHUP is also
supported on Unix.

### Architecture

`serve(mut self, ...)` owns all `ProxyServer` fields. A `tokio::sync::mpsc` channel
carries reload triggers from three sources:

1. **File watcher** — a background `std::thread` runs `notify::recommended_watcher`
   on the config file's parent directory, filtering by filename and debouncing at
   200ms. Watching the parent (not the file) handles editor write-to-tmp + rename
   patterns that change the file's inode.
2. **SIGHUP handler** (Unix) — a `tokio::spawn`ed task listens for `SIGHUP` signals.
3. **Explicit channel** (tests) — `reload_trigger()` returns a `Sender<()>` that
   tests use to trigger deterministic reloads.

All three send `()` to the same channel. The accept loop receives via
`tokio::select!` alongside shutdown and accept branches.

### What gets reloaded

On reload, `apply_reload()` re-reads the config file from disk and:

- Compiles a new `FilterEngine` and `CredentialEngine`
- Re-resolves `auth_username` / `auth_password` (including `${ENV_VAR}` expansion)
- Reopens the audit logger if the path changed
- Replaces `self.config` and rebuilds `tunnel_handler`

Non-reloadable fields (`bind_address`, `ca_cert`, `ca_key`) are compared against
the running config; changes log a warning but are not applied.

If any step fails (bad TOML, rule compilation error, missing env var), the entire
reload is aborted and the proxy continues with the previous valid config.

### Connection isolation

Existing connections are unaffected by reloads. `spawn_connection()` clones the
current `Arc<FilterEngine>`, `Arc<TunnelHandler>`, etc. at connection time. After
a reload, only new connections see the updated config. This is the same isolation
model used for all shared state in the proxy.

### Test infrastructure

`ReloadableProxy` (in `tests/config_reload_test.rs`) wraps `ProxyServer` with a
temp config file, explicit reload trigger, and `Notify`-based completion signal.
Tests write a new config, send on the trigger, and `await` the `Notify` to ensure
the reload is fully applied before making assertions. A new `reqwest::Client` must
be created after reload because reqwest pools CONNECT tunnels.

## Certificate Validity and Cache Expiry

Per-host certificates are valid for 30 days, CA certificates for 10 years, and both are backdated
1 hour.

The cert cache has no TTL of its own: it stores the `not_after` that `generate_cert_for_host`
returns and evicts an entry once `now + 1h > not_after`, checked against `SystemTime`. An
independent TTL measured with `Instant` is wrong on hosts that suspend, since `Instant` does not
advance across a suspend while certificate validity does — see
devdocs/lessons/cert-cache-wall-clock-expiry.md. Keeping the deadline in one place also stops the
cache and the certificate drifting apart.

The backdate exists because `not_before = now` leaves no tolerance for a client whose clock trails
the proxy's.

## Upstream TLS Root CAs

By default, the proxy trusts both `webpki-roots` (Mozilla's bundled root CA bundle) and
native/system root certificates loaded via `rustls-native-certs`. This matches the behavior
of most Rust HTTP clients (reqwest, etc.) and ensures compatibility with servers whose
certificate chains use roots present in the OS store but not in the Mozilla bundle.

The `upstream_tls_ca` config option overrides both sources — when set, only the specified
CA cert is trusted. This is used in tests with self-signed upstream servers.

The Alpine Docker image includes `ca-certificates` so that native cert loading works
inside containers.

## Docker Image

### Alpine over scratch

Alpine adds ~7MB over a `scratch` image but provides a shell (ash) for healthchecks
and debugging. `wget --spider` is available out of the box for compose healthchecks,
whereas `scratch` would require a custom healthcheck binary or none at all.

### Single-stage Dockerfile

The Dockerfile copies a pre-built binary rather than building inside Docker. The CI
workflow already builds a statically-linked musl binary and verifies it — duplicating
that build in a multi-stage Dockerfile would add complexity and build time for no
benefit. The binary is copied to the build context root before `docker build`.

### Healthcheck with nc

Alpine doesn't include bash, so the previous `bash -c 'echo > /dev/tcp/...'` healthcheck
doesn't work. Since the proxy returns HTTP 451 for unmatched requests (including
healthcheck probes to `http://127.0.0.1:8080/`), HTTP-level checks like `wget --spider`
fail. Instead, `nc -z 127.0.0.1 8080` performs a TCP port check — available via BusyBox
in Alpine without extra packages.


## Dashboard recent-audit buffer

The dashboard's "recent blocked requests" and "audit log browser" panels read
from an in-memory ring buffer attached to `AuditLogger` (capacity ~500 entries),
not from the JSONL file on disk. Rationale:

- Reuses the existing write site — the logger already serializes every decision,
  so we get the same data for free.
- Keeps the JSONL file contract untouched: the file is the
  source-of-truth, append-only, exact bytes the user expects from `tail`.
- Avoids parsing a potentially-large JSONL file on every dashboard load.
- Memory is bounded (snapshots strip request/response bodies — only
  `event`, `decision`, `reason`, method, URL, host, timestamp, and any
  `permissive_*` fields are kept).

The dashboard footnotes the audit panel with "older entries available in
the audit log file on disk" so users know the in-memory view is
intentionally truncated.

## Timeboxed permissive mode

The combined permissive decision lives in `PermissiveState { base, approvals }`
(`src/proxy/mod.rs`), held directly by `ProxyHandler` / `TunnelHandler`.
`PermissiveState::is_active()` returns `base || approvals.is_permissive_active()`:
`base` is the permanent `proxy.permissive = true` config flag, and the optional
`ApprovalManager` layers the runtime dashboard toggle on top so it can be flipped
without a config reload. When the expiry timer fires, the manager calls
`request_rebuild()` on the same channel approval-rule changes use, so a new
`TunnelHandler` is broadcast and subsequent requests see the flipped flag.

**Deferred refactor (intentional, not yet done):** the proxy core merges a static
config layer with a dynamic (approvals) layer by hand in two places — the
permissive flag (`PermissiveState`) and the rule set (`config.rules ++
approvals.active_rules()`, rebuilt on grant/expire). In both, `ApprovalManager`
leaks into the core as an `Option` the handlers thread around. The cleaner shape
is a single policy source the core queries (`policy.current_rules()`,
`policy.is_permissive()`) that composes static+dynamic internally, making the
approvals subsystem just one provider behind that interface. `PermissiveState` is
a half-step — it still hardcodes the `base || approvals` composition.

Permissive-mode toggles emit dedicated audit entries
(`AuditEvent::PermissiveEnabled` / `PermissiveDisabled`) with
`permissive_duration_secs` and `permissive_source` (`dashboard`,
`dashboard_clear`, `expired`) fields. Method/URL/host fields are set to `"-"`
placeholders since these entries are not per-request — keeping the schema
consistent rather than introducing per-variant required-vs-optional rules.

## Dashboard UI: Preact + htm, vendored

The dashboard page is a Preact app written with `htm` tagged templates rather than
the raw `innerHTML` string concatenation it started as. The motivation is escaping:
string building needed an `escapeHtml()` call at every interpolation point, and one
missed call is an XSS hole. Values interpolated into `htm` templates are inserted as
data, so escaping is structural.

`htm`'s `preact/standalone` build (preact + hooks + htm, ~13 KB) is vendored at
`src/approvals/vendor/htm-preact-standalone.module.js` and served at `GET /preact.js`.
Vendored rather than CDN-loaded because the dashboard must work offline and the whole
UI is `include_str!`-embedded in the binary. `htm` rather than JSX so there is no
build step — no npm toolchain in the Rust build.

Class names and element ids are the contract the Playwright page objects
(`e2e/pages/dashboard.ts`) rely on; keep them stable across markup changes.
