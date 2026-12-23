# Operator guide

This guide is for the person who runs a Kipu instance. For how the system works, see [architecture.md](architecture.md).

> **Status: pre-alpha.** `kipu serve`, `kipu admin bootstrap` and `kipu version` work. Each other command or key below is marked **planned** when it is not built yet.

## Deployment modes

| Mode | Control plane | Blobs | Typical use |
| --- | --- | --- | --- |
| Single node | SQLite | Local path | One workstation or laptop, fully offline. |
| Team | SQLite or PostgreSQL | S3-compatible or SMB, behind a reverse proxy | A lab or company on a private network. |
| Public | PostgreSQL | S3-compatible, optionally behind a CDN | An open instance with anonymous reads enabled. |

PostgreSQL and the S3 and SMB backends are planned (work packages W3.4, W2.5 and W2.6). Single-node SQLite with local blobs is the first mode to arrive.

Kipu makes no outbound network request unless the operator configures one (SSO, an S3 endpoint, webhooks). There is no telemetry and no update check by default.

## Packaging

Three artifacts are defined in the repository. None of them serves traffic until `kipu serve` exists.

- **A static binary.** Built with `cargo build --release -p kipu`.
- **A container image.** Built from the repository [Dockerfile](../Dockerfile). Its runtime is distroless and runs as UID 65532. It has no shell, so it has no built-in health check.
- **A systemd unit.** [deploy/kipu.service](../deploy/kipu.service) runs the server as an ephemeral unprivileged user with state in `/var/lib/kipu`.

## Configuration

The server reads one TOML file. The example is [deploy/kipu.example.toml](../deploy/kipu.example.toml). The keys:

| Key | Meaning |
| --- | --- |
| `data_dir` | Runtime state directory. The unlock token is written under it. |
| `[server] listen` | Address to bind. Defaults to loopback, `127.0.0.1:8080`. |
| `[server] base_url` | Public address that users and clients see. |
| `[database] url` | Database location. `sqlite://` URLs are the default for a single node. |
| `[storage.<name>]` | A blob backend. `kind = "local"` needs `root`. `s3` and `smb` are planned. |

Rules that apply to every key:

- Store no secrets in the file. Credentials come from an environment variable (`env:NAME`) or a file (`file:/path`), never from the database.
- A non-loopback listener needs TLS. Put a TLS terminator in front, or use the built-in rustls listener once it exists.
- In a container the listener must be `0.0.0.0:8080`, so the published port can reach the process. The container reads its configuration from `/etc/kipu/kipu.toml`, which must be mounted because the image does not include one.

## First run

On the first start with an empty data directory:

1. The server generates a one-time unlock token and writes it to `{data_dir}/secrets/initial-admin-token` with mode 0600. It prints the token once to the startup log. Read it from the log, or from the file while setup is open.
2. Until setup finishes, every route except the unlock page and `/healthz` answers `503` (`setup-required`). A newly exposed instance cannot be used by a remote visitor.
3. The first browser visit asks for the token.
4. A short wizard follows. It creates the first administrator (handle, email and password), confirms the base URL, sets whether anonymous access is on (default off), sets who may create organizations (default: administrators only) and sets the default visibility of new repositories (default: Private).
5. On completion the token file is deleted, and the unlock page is disabled for the life of the instance.

Running Kipu on one's own machine uses the same flow with the default loopback address. To move to a team server later, change the bind address and base URL and add a TLS terminator. Data, accounts and repositories carry over unchanged.

### Automated setup

Containers and CI can skip the wizard in either of two ways. Both mark setup complete. The administrator's email is `{handle}@localhost` until it is changed, because the command has no email option. `admin` is a reserved namespace and cannot be a handle.

- `kipu admin bootstrap --handle {handle} --password-file {path}`
- A `[bootstrap]` section in the configuration, with the same keys (`handle`, `password_file`). See the commented example in `deploy/kipu.example.toml`.

### Organizations

Setup asks who may create organizations: instance administrators only, or any account. Whoever creates one becomes its owner and runs it from then on: people join by accepting an invitation, and roles are managed under `/orgs` or with `kipu org`, `kipu team` and `kipu model access`. An instance administrator can manage every organization, for example when its only owner has left. An organization can be deleted once it has no models left. A soft-deleted model still counts until an instance administrator removes it for good with `DELETE /api/v1/admin/models/{namespace}/{name}`.

### Lost administrator password (planned)

Run `kipu admin reset-password {handle}` on the server host. It needs filesystem access to the data directory. Physical or shell access to the host is the root of trust, as with a CI server.

## Backups and restore

Blobs are immutable and content-addressed, so ordinary storage replication copies them safely. The database needs a snapshot:

- `kipu backup` (planned) snapshots the database.
- Restore needs the database snapshot and the blob backends together (`kipu restore`, planned).

Keep backups of the database and of each storage backend.

## Upgrades (planned)

- Migrations are forward-only and run at startup.
- `kipu migrate-db --check` (planned) previews pending migrations without applying them.
- Back up before any upgrade.

## Health and observability (planned)

- `GET /healthz` answers during setup and after it.
- `GET /metrics` serves Prometheus metrics.
- Logs are structured. OpenTelemetry export exists in the design and is off by default.
- Use an HTTP probe from your orchestrator for health. The container image has no health check of its own.

## Storage administration (planned)

- `kipu fsck` re-hashes a backend and reports mismatches.
- `kipu gc` runs mark-and-sweep garbage collection. It is a dry run unless confirmed, and it keeps unreferenced blobs for a 7-day grace period by default.
- `kipu migrate` moves a repository between backends.
