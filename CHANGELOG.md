# Changelog

All notable changes to this module. Versions follow [semver](https://semver.org/):
from v1.0.0 on, breaking API changes only happen in a new major version.

## v1.5.0

Security release. Upgrade every consumer.

### Security

- `webpush`: `Send` only delivers to known browser push services (FCM,
  Mozilla, Apple, WNS) over https on the default port, never follows a
  redirect, and gives up after `SendTimeout` (10s). Before, a client could
  register any URL as its subscription endpoint, such as an internal service
  or the cloud metadata address, and the server would POST to it (SSRF).
  New `AllowedEndpoint` lets apps refuse such endpoints when a subscription
  is saved.
- `ratelimit`: evicting the least recently seen key when a `Store` is full is
  now O(1). Before, every new key at the cap scanned all 50,000 entries while
  holding the store's mutex (about 0.7ms per request), so a flood of distinct
  keys, such as IPv6 addresses or spoofed `X-Forwarded-For` values, could
  stall all traffic.
- `httpx`: new `TrustedRealIP` middleware, which sets `RemoteAddr` from
  `X-Forwarded-For` only when the peer is a trusted proxy, plus `RemoteIP`,
  `AccessLogWith(ClientIPFunc)` and `IPv6Prefix64` (rate-limit IPv6 clients
  per /64). `ClientIP`, `IPRateLimit` and `AccessLog` are deprecated: they
  trust `X-Forwarded-For` from any peer, so a client reaching the backend
  directly picks its own rate-limit bucket and logged IP.
- `auth`: a token whose `typ` claim is set to anything but `Bearer` is
  rejected, so a Keycloak ID token (`typ: ID`) no longer passes as an access
  token.
- Dependencies upgraded past known advisories, most importantly kin-openapi
  0.139.0 → 0.153.0. That version fixes unauthenticated panics and a
  stack-overflow crash in request validation, which `oapi.Validator` runs on
  every request. Also chi 5.5.0, goldmark 1.8.7, golang-jwt 5.4.0, keyfunc
  3.9.2, pgx 5.13.0 and current golang.org/x modules.

### Changed

- Requires Go 1.26 (`go 1.26.0`). Go 1.25 is out of support and has
  standard-library vulnerabilities with no 1.25.x fix; build with the latest
  1.26 patch release.
- `oapi` docs: mount `httpx.MaxBytes` and a panic recoverer before
  `Validator`.

## v1.4.0

- New package `tz`: `Valid` checks a user-supplied IANA zone name (non-empty,
  at most 64 bytes, not `"Local"`, loadable); `Location` resolves one with a
  UTC fallback and never returns `time.Local`.
- `pgxutil.CheckViolationConstraint` (and `CheckViolationCode`): the name of
  the CHECK constraint a write violated (SQLSTATE 23514).

## v1.3.0

- New package `migrate`: applies numbered SQL migration files (usually an
  `embed.FS`) to PostgreSQL exactly once each. Tracking table
  (`schema_migrations` by default) with file name and SHA-256 checksum; one
  transaction per file, stopping at the first error; a session advisory lock
  so concurrent runs apply each file once; `-- migrate:no-transaction` files
  run statement by statement for `CREATE INDEX CONCURRENTLY`; out-of-order
  files are refused unless `AllowOutOfOrder`; an edited applied file only logs
  a warning; `Baseline` records the files of an existing untracked schema as
  applied on the first run instead of re-running them.

## v1.2.0

- `pgxutil.PoolOptions.IdleInTxTimeout`: sets
  `idle_in_transaction_session_timeout` on every pooled connection, so a
  session left idle inside an open transaction is ended instead of pinning its
  connection and locks. Zero keeps the server default.

## v1.1.0

- `httpx.Compress(level, extraTypes...)`: gzip/deflate-encodes `application/json`
  responses (plus any extra content types) for clients that accept it; other
  content types (file downloads, CSV, ZIP) pass through untouched. Mount it
  inside `AccessLog` so `bytes_sent` is the compressed size.
  `httpx.DefaultCompressLevel` = 5.

## v1.0.0

First stable release. The API is unchanged from v0.4.0; this tag commits to it.

## v0.4.0

- `authmw.Reject(status, code, message)`: a `Config.Resolve` error created with
  it is written as that response (e.g. 403 when the identity lacks an app role
  or a local account is disabled) instead of a 500. Rejections are never cached.

## v0.3.1

- `oapi.Message` reports the innermost schema error, so a failure inside an
  `allOf`/`anyOf`/`oneOf` request schema names the actual field instead of
  "doesn't match all schemas".

## v0.3.0

- `oapi.Options.RejectUnknownRoutes`: treat the spec as a strict route
  allow-list — a request matching no spec route gets 404 `NOT_FOUND` instead of
  passing through. Off by default.
- `oapi.Lint` also builds the request router, catching specs that validate but
  can't be routed at runtime.

## v0.2.0

- `httpx.TrustedProxyClientIP(cidrs)`: honour `X-Forwarded-For` only when the
  direct peer is a configured proxy.
- `pgxutil.PoolOptions.StatementTimeout`: per-connection `statement_timeout`.
- Fix: `auth.New` no longer ties the hourly background JWKS refresh to its
  context (a short startup-timeout context used to stop the refresh). Documented
  that an unreachable JWKS at startup is not an error.

## v0.1.0

Initial release: `auth`, `authmw`, `httpx`, `accesslog`, `ratelimit`, `oapi`,
`sqid`, `pgxutil`, `webpush`, `mdsafety`, `kcadmin`.
