# devlake-go

Reusable Go building blocks for JSON API backends that authenticate with
Keycloak: token verification and auth middleware, HTTP helpers, rate
limiting, OpenAPI request validation, PostgreSQL (pgx) helpers, Web Push and
more. It is especially aimed at several services sharing one Keycloak realm,
so the same plumbing lives in one place instead of being copy-pasted between
services and drifting apart.

```
go get github.com/FelipeGaher/devlake-go@latest
```

| Package | What it does |
|---|---|
| `auth` | Verifies Keycloak access tokens: RS256 against the realm JWKS, required `iss` **and `azp`** allow-lists, 30s clock-skew leeway. Returns an `Identity` (sub, email, names, realm + client roles). `DisplayNameFallback` never leaks an email as a username. |
| `authmw` | net/http auth middleware, generic over the app's principal type `T`. A `Resolve` callback find-or-creates the local user (and can deny with `authmw.Reject`, e.g. a 403 for a missing app role); a per-subject `Cache[T]` (TTL, re-resolve when the email changes, size cap, `Invalidate`) avoids a DB hit per request. `RequireRealmRole` / `RequireClientRole`. |
| `httpx` | `{error, message}` JSON error body + pluggable `ErrorWriter`; JSON-tag-aware validator + plain-English `FormatValidationError`; `TrustedProxyClientIP` / `TrustedRealIP` (`X-Forwarded-For` honoured only from configured proxy CIDRs) + `RemoteIP`; `KeyedRateLimit` with `IPv6Prefix64` keys; `SecurityHeaders`; `MaxBytes`; `Compress` (gzip for JSON responses); structured `AccessLogWith`. `ClientIP`, `IPRateLimit` and `AccessLog` are deprecated: they trust `X-Forwarded-For` from anyone. |
| `accesslog` | Fixed-schema JSON traffic log line (incoming requests and outgoing calls). |
| `ratelimit` | In-memory per-key token buckets with idle pruning and a size cap (O(1) least-recently-seen eviction). |
| `oapi` | OpenAPI request-validation middleware (kin-openapi) + `Lint` for a CI spec check. |
| `sqid` | Opaque Sqids encoding of int64 database ids for the API surface. |
| `pgxutil` | pgx pool `Connect` (optional per-connection `statement_timeout`), `DBTX`, `WithTx`, unique- and check-violation helpers. |
| `tz` | Validates user-supplied IANA zone names (`Valid` rejects `"Local"`, which `time.LoadLocation` accepts and PostgreSQL doesn't) and resolves them with a UTC fallback (`Location`). |
| `migrate` | Applies embedded, numbered SQL migration files once each: tracking table with checksums, one transaction per file, stop on first error, advisory lock against concurrent runs, `-- migrate:no-transaction` files, one-time baseline of an untracked schema. |
| `webpush` | Batch Web Push send with Urgency High + 1h TTL, dead-subscription callback, access logging. Only delivers to known browser push services (`AllowedEndpoint`, which apps should also check when saving a subscription), with no redirects and a per-attempt timeout. |
| `mdsafety` | Write-time validation that Markdown sticks to a safe subset (no raw HTML, https/mailto links, https images, bounded nesting). |
| `kcadmin` | Dev-tooling Keycloak client: seed users through the Admin API, get user tokens through the password grant. |

## Wiring auth

```go
verifier, err := auth.New(ctx, cfg.KeycloakJWKSURL,
    auth.SplitList(cfg.KeycloakIssuer),             // browser-facing iss value(s)
    auth.SplitList(cfg.KeycloakAuthorizedParties))  // this service's client id(s), e.g. "my-app-frontend"
if err != nil { log.Fatal(err) }

type Principal struct{ UserID int64; Plan string }
cache := authmw.NewCache[Principal]() // ONE per process; share with anything that calls Invalidate

realIP, err := httpx.TrustedRealIP(cfg.TrustedProxies) // e.g. the nginx container's CIDR
if err != nil { log.Fatal(err) }

r.Use(realIP)                         // first: RemoteAddr = real client, unspoofable
r.Use(httpx.AccessLogWith(httpx.RemoteIP))
r.Use(httpx.Compress(httpx.DefaultCompressLevel)) // inside AccessLog: logs compressed bytes
r.Use(chimw.Recoverer)
r.Use(httpx.MaxBytes(httpx.DefaultMaxBodyBytes))
r.Use(httpx.KeyedRateLimit(ratelimit.NewStore(50, 100), httpx.IPv6Prefix64(httpx.RemoteIP), nil))
r.Use(oapiValidator) // oapi.Validator(spec, oapi.Options{RejectUnknownRoutes: true})
r.Group(func(r chi.Router) {
    r.Use(authmw.Middleware(authmw.Config[Principal]{
        Verifier: verifier,
        Cache:    cache,
        Resolve: func(ctx context.Context, id auth.Identity) (Principal, error) {
            uid, plan, err := users.FindOrCreateByKeycloakSub(ctx, id.Subject, id.Email,
                auth.DisplayNameFallback(id, "user"), id.Name)
            return Principal{uid, plan}, err
        },
        LogUserID: func(p Principal) int64 { return p.UserID },
    }))
    // handlers: p, _ := authmw.Principal[Principal](r.Context())
})
```

**Always set the `azp` allow-list.** Applications sharing a realm all get
tokens with the same issuer and signing keys, so without it a token minted
for one application's client is accepted by every other application.

**Set `TrustedProxies` in every proxied deployment.** With none, the client
IP is the direct peer, so behind a reverse proxy every request shares the
proxy's address and one rate-limit bucket.

## Saving push subscriptions

A subscription endpoint comes from the client, and the server later POSTs to
it. Refuse anything that isn't a real browser push service when it is saved:

```go
if !webpush.AllowedEndpoint(req.Endpoint) {
    httpx.WriteError(w, http.StatusBadRequest, httpx.CodeInvalidRequest, "unsupported push endpoint")
    return
}
```

`webpush.Send` skips such endpoints too, so rows saved before this check
never get contacted.

## Running migrations

Keep numbered `.sql` files (`001_init.up.sql`, `002_add_index.up.sql`, …;
`.down.sql` files are ignored) in a directory with a tiny embedding package:

```go
// migrations/embed.go
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
```

Apply them from the app, typically both as a `migrate` subcommand (run by the
deploy before the new version replaces the old one, so a failing migration
stops the deploy) and at startup (so local runs always have the current
schema):

```go
res, err := migrate.Up(ctx, pool, migrations.FS, migrate.Options{
    // Only for a database whose schema existed before it was tracked:
    // if the tracking table is empty and "users" exists, record files
    // 001..026 as applied without running them.
    Baseline: &migrate.Baseline{IfTableExists: "users", Through: 26},
})
```

Each file runs in its own transaction together with its tracking row; the
first failure stops the run and leaves that file unapplied. A file whose first
line is `-- migrate:no-transaction` runs statement by statement outside a
transaction (for `CREATE INDEX CONCURRENTLY`); write such files to be
re-runnable. The connection running migrations has `statement_timeout`
disabled; set `Options.LockTimeout` to fail fast instead of queueing behind a
busy table.

## Rules

- Packages never import application code; applications plug in through
  interfaces, callbacks and type parameters.
- Pin a tagged version in each consumer's `go.mod`. Avoid committing a
  `replace` directive pointing at a local checkout: it breaks builds (e.g.
  Docker) that only see the consumer's own directory. For local
  co-development use a gitignored `go.work`:

  ```
  go work init . /path/to/devlake-go
  ```
- Semver from v1.0.0: breaking API changes only in a new major version. See [CHANGELOG.md](CHANGELOG.md).
