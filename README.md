> Native Elixir Matrix 1.19 support includes signed room graphs, federation and
> homeserver E2EE services, tested against Synapse and real Rust-backed clients.
> River rooms share the graph; its client encryption UI is separate client work.
> See [the compatibility status and rollout notes](docs/matrix-compatibility.md).

## Gravitas dashboard and Kubernetes

The signed-in home now lists connected and available services. Administrators maintain the shared service catalog; Groups keeps the existing room experience. See [DigitalOcean Kubernetes deployment and service integration](docs/kubernetes.md) for release images, database storage, optional failover, wildcard TLS, secret configuration and the app-side PKCE login contract.

# Lakehouse — IAM + Matrix-style rooms + WebRTC orchestration (Elixir umbrella)

This repository implements the architecture described in `original-plan.md`:

Cloudflare launch preparation is documented in [docs/cloudflare.md](docs/cloudflare.md):
Workers launch the production Phoenix release in a Container, and `@user:domain`
identities discover their IAM host through `/.well-known/webfinger`. The demo app
uses discovery before starting the existing PKCE login flow. The Forgefile includes
a separate `cloudflare` deployment target; the local `web` target stays available.

- **OTP-first**: federated IAM sessions, supervised room actors, Registry-backed routing.
- **iam-server compatible HTTP surface** for integrations that already speak that protocol.
- **Bounded contexts**: `lakehouse_iam` (identity + RBAC), `lakehouse_matrix` (rooms + `RoomServer`), `lakehouse_web` (HTTP + Channels + Presence).

## Umbrella applications

| App | Responsibility |
|-----|----------------|
| `lakehouse_iam` | `LakehouseIam.Repo`, principals/credentials/RBAC, HS256 JWT, persistent PKCE sessions and single-use codes |
| `lakehouse_matrix` | Room persistence (shared Postgres schema), `LakehouseMatrix.RoomServer`, `DynamicSupervisor` |
| `lakehouse_web` | Phoenix endpoint, iam-server routes, `/api/v1` REST, sockets |

## Prerequisites

- Elixir ~> 1.14 and Erlang/OTP compatible with Phoenix 1.7
- PostgreSQL 14+ (or Docker — see below)

## Local setup (without Docker)

```bash
cd /home/jeeth/elixir/iam-matrix
mix deps.get
mix ecto.create -r LakehouseIam.Repo
mix ecto.migrate -r LakehouseIam.Repo
mix run apps/lakehouse_iam/priv/repo/seeds.exs
mix phx.server
```

Configure Postgres in `config/dev.exs` via environment variables:

| Variable | Default |
|----------|---------|
| `POSTGRES_HOST` | `localhost` |
| `POSTGRES_USER` | `postgres` |
| `POSTGRES_PASSWORD` | `postgres` |
| `POSTGRES_DB` | `lakehouse_dev` |

Listen address / port:

| Variable | Default |
|----------|---------|
| `PHX_LISTEN_ADDRESS` | `127.0.0.1` — use `0.0.0.0` to bind all interfaces (e.g. containers) |
| `PORT` | `4000` |

### Environment (iam-server parity)

| Variable | Purpose |
|----------|---------|
| `JWT_SECRET` | HS256 signing material (hashed to a 256-bit oct key internally) |
| `IAM_ADMIN_USERNAME` | Superadmin username (default `admin`) |
| `IAM_ADMIN_PASSWORD` | When set, bootstrap creates or resets the superadmin account and accepts this password at login |
| `IAM_RELAXED_CALLBACK_URLS` | Non-empty allows loopback/private callback URLs for federated login (still blocks `169.254.0.0/16`) |
| `SECRET_KEY_BASE` | Phoenix endpoint (optional in dev; required in prod via `config/runtime.exs`) |
| `DATABASE_URL` | Production database |

## Docker Compose (PostgreSQL + app)

From the repo root:

```bash
docker compose build
docker compose up
```

This starts:

- **postgres** — `postgres:16-alpine`, database `lakehouse_dev`, port **5432** on the host.
- **lakehouse** — umbrella app on port **4000**, waits for Postgres with `pg_isready`, runs `ecto.create`, `ecto.migrate`, seeds, then `mix phx.server`.

Environment overrides (optional): `JWT_SECRET`, `SECRET_KEY_BASE`, `IAM_ADMIN_USERNAME`, `IAM_ADMIN_PASSWORD`, `IAM_RELAXED_CALLBACK_URLS`.

To rebuild after code changes:

```bash
docker compose build --no-cache lakehouse && docker compose up
```

## Web UI (HTML)

- `GET /` — sign-in form (supports federated return query params `username`, `sessionID`, same idea as iam-server `GET /?username&sessionID`)
- `GET /register` — registration form
- `POST /web/login` — browser login (CSRF-protected); sets host-only session/refresh cookies and redirects to `/dashboard`
- `POST /web/register` — browser registration (CSRF-protected)
- `GET /profile` — HTML when opened in a browser if you are logged in via session, or JSON with `Accept: application/json` / API clients using Bearer token
- `GET /profile/password` — change password form (session or Bearer)
- `POST /web/profile/password` — submit password change (`current_password`, `new_password`, `new_password_confirm`). Bootstrap admin cannot use this when `IAM_ADMIN_PASSWORD` is set (same as iam-server); change the env and restart instead.
- `GET /admin` — **admin only** (bootstrap account or an active user with a global `admin` role): redirects to settings with registration policy and pending account approval
- `GET /admin/users` — **admin only**: server accounts with approval, suspension and permanent deletion controls
- `POST /web/admin/registration` — **admin only**, CSRF-protected registration key and auto-approval settings
- `POST /web/admin/users/admin-role` — **superadmin only**, CSRF-protected global admin grant change using `username` and `admin` (`true` or `false`)
- `POST /web/admin/users/suspend` — **admin only**, CSRF-protected suspension; invalidates sessions and prevents login
- `POST /web/admin/users/delete` — **admin only**, CSRF-protected permanent deletion; requires suspension first
- `POST /web/admin/approve` — **admin only**, form field `username` to activate an account
- `POST /web/logout` — CSRF-protected browser logout; revokes this Gravitas login and connected service sessions, keeping saved consent. `GET /logout` shows a confirmation form.

JSON **iam-server**-compatible endpoints retain their existing fields (no CSRF). `POST /login` also returns a rotating refresh token; use body-only `POST /refresh` and `POST /revoke`. Browser refresh sessions last at most 30 days. Integrated subdomains use the shared non-credential sign-in cookie to start silent PKCE login; see [session and service integration](docs/kubernetes.md#dashboard-and-service-integration).

Additional JSON (Bearer required):

- `POST /profile/password` — body/urlencoded `current_password`, `new_password`, `new_password_confirm` → `{"message":"Password updated."}` or error JSON with `message` (403 for env-backed admin password)
- `POST /admin/approve` — **admin** Bearer only; JSON body `{"username":"..."}` to approve a pending user

The environment-backed superadmin can promote active accounts and demote admins in **Administration → User accounts**. Additional admins have the standard administration permissions and keep their existing passwords, which they may change normally. Only the superadmin can change global admin grants in Gravitas. Role changes take effect on the next request, including for existing sessions. Resource-scoped `admin` grants do not grant Gravitas administration.

## IAM routes (compatible with `iam-server`)

- `POST /backend/register` JSON `{username, callerURL, redirectURL, codeChallenge, codeChallengeMethod, scope, feedback}` → `{sessionID, username}` (PKCE; no client secret / publicKey)
- `GET /oauth/authorize?sessionID=` → login + consent → redirect with `code`
- `POST /oauth/token` → opaque access/refresh tokens
- `GET/POST /app/v1/*` → third-party profile, chats, events
- `POST /login` JSON or urlencoded `username`, `password`, optional `sessionID` for federated completion
- `POST /register` signup with `full_name`, `username`, `password`, and `registration_key` (automatically active when the administrator enables key-based auto-approval; otherwise pending approval)
- `GET /logout` (with session + `Accept: application/json` for API-style response, or use browser for redirect)
- `GET /profile` with `Authorization: Bearer <HS256 JWT>` or browser session after `/web/login`

## API + realtime

- `GET|POST /api/v1/rooms` … — bearer JWT required (`LakehouseWeb.Plugs.BearerAuth`).
- Phoenix Channel `room:<uuid>` on `/socket` — pass `token` (HS256) in socket params.

## Tests

Callback URL policy tests are DB-free:

```bash
mix test apps/lakehouse_iam/test/lakehouse_iam/auth/callback_url_test.exs --no-start
```

Full `mix test` (and any tests that hit `LakehouseIam.Repo`) require PostgreSQL matching `config/test.exs`, then start apps as usual (omit `--no-start`).

## Shared contacts

See [Gravitas contacts](docs/contacts.md) for delegated permissions, contact requests, River friend projection, migration compatibility and release order.

## App feedback

Connected apps can receive administrator-approved bug reports in Matrix. The [feedback integration guide](docs/app-feedback.md) covers registration metadata, permitted attachments, and moderation.

## Protocol capability registry

Gravitas supports private per-user protocol subscriptions, semver capability discovery and durable multicast. See [the PCR API and deployment guide](docs/protocol-registry.md).

### Registration and account administration

Administrators manage the registration key and “Auto-approve anyone with the registration key” checkbox in **Settings → Registration**. Both browser and API signups require the database key. Auto-approval is off by default; enabling it activates future signups and assigns the normal member role. It does not approve existing pending accounts. Changing the key invalidates the previous key immediately. The key is visible only to administrators and is filtered from request logs.

The migration imports `IAM_REGISTRATION_KEY` once for existing installations. Thereafter the database is authoritative and the environment variable can be removed. New installations without an imported key keep public registration closed until an administrator saves a key. Production boot no longer requires that environment variable.

**Administration → User accounts** lists all local accounts. Suspension blocks browser, API, app and Matrix access, revokes existing credentials, and cannot be reversed by the pending-account Approve action. Deletion is disabled until an account is suspended and that condition is enforced on the server. Administrators cannot suspend or delete themselves or the configured bootstrap administrator. Deletion requires a confirmation in the browser.

Permanent deletion removes the principal, credentials, profile/picture, sessions, app grants/tokens, contacts, device state, encryption keys/backups and uploaded media (including thumbnails). It leaves joined rooms and prunes the account’s stored message payloads and erasure archives. Signed Matrix authorization structure, including historical sender and membership identifiers, remains so shared rooms and federation continue to work; other servers and already downloaded copies are outside this server’s control. A one-way username fingerprint prevents re-registration from inheriting the deleted Matrix identity or legacy credentials. A failed upload-store deletion leaves the account suspended and reports failure so the administrator can retry.
