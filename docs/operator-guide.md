# Operator guide

This guide is for the person who runs a Kipu instance. For how the system works, see [architecture.md](architecture.md).

> **Status: pre-alpha.** `kipu serve`, `kipu admin bootstrap` and `kipu version` work. Each other command or key below is marked **planned** when it is not built yet.

## Deployment modes

| Mode | Control plane | Blobs | Typical use |
| --- | --- | --- | --- |
| Single node | SQLite | Local path | One workstation or laptop, fully offline. |
| Team | SQLite or PostgreSQL | S3-compatible or SMB, behind a reverse proxy | A lab or company on a private network. |
| Public | PostgreSQL | S3-compatible, optionally behind a CDN | An open instance with anonymous reads enabled. |

SQLite with local or S3-compatible blobs works today. PostgreSQL and the SMB backend are planned.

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
| `[gc]` | Garbage collection; see [Storage maintenance](#storage-maintenance). |
| `[storage.<name>]` | A blob backend. `kind = "local"` needs `root`; for `kind = "s3"` see [S3-compatible storage](#s3-compatible-storage). `smb` is planned. When any backend is configured, one must be named `default`: new models use it unless told otherwise. |

Rules that apply to every key:

- Store no secrets in the file. Credentials come from an environment variable (`env:NAME`) or a file (`file:/path`), never from the database.
- A non-loopback listener needs TLS. Put a TLS terminator in front, or use the built-in rustls listener once it exists.
- In a container the listener must be `0.0.0.0:8080`, so the published port can reach the process. The container reads its configuration from `/etc/kipu/kipu.toml`, which must be mounted because the image does not include one.

### S3-compatible storage

```toml
[storage.archive]
kind = "s3"
endpoint = "https://s3.example.internal"
bucket = "models"
credentials = "env:KIPU_ARCHIVE_S3"
```

| Key | Meaning |
| --- | --- |
| `endpoint` | Required. `http://` or `https://` and a host, without a path. |
| `bucket` | Required. It must exist; Kipu does not create it. |
| `credentials` | Required. `env:NAME` or `file:/absolute/path`. The value is `ACCESS_KEY:SECRET_KEY` on one line and is read at startup. |
| `region` | Signing region. Defaults to `us-east-1`. |
| `prefix` | Key prefix inside the bucket. Defaults to the bucket root. |
| `path_style` | `true` (default) puts the bucket in the path, as most self-hosted servers expect; `false` puts it in the host name. |
| `part_size_mib` | Size of one upload part, 5 to 1024. Defaults to 32. |

- The key pair needs to read, write, delete and list objects in the bucket, and to abort multipart uploads.
- Each running upload to the bucket holds about one part in memory, so a larger `part_size_mib` costs memory. For blobs of more than 1,000 parts the later parts grow, so that very large files fit within 10,000 parts.
- An upload is assembled in `data_dir` before it goes to the bucket, so `data_dir` needs room for the largest file being pushed.
- Set a bucket lifecycle rule that aborts incomplete multipart uploads after a few days. Kipu aborts its own failed ones, but cannot do so if the process is killed.
- A model's backend is chosen when it is created (in the browser, or with `kipu model create --storage archive`) and cannot be changed yet. Do not rename or remove a backend that models use: their files stop being served until it is back.
- Missing or malformed credentials stop the server at startup. A bucket that cannot be reached does not. Check it under **Administration**, **Storage** (`/admin/storage`), which shows whether each backend answers and how much it holds.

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

## Storage maintenance

Two jobs look after stored files. Instance administrators start them under **Administration**, **Maintenance** (`/admin/jobs`), where every run and its report is listed, or from the command line with a token that has the `models:admin` scope and is not limited to some namespaces. One job runs at a time, on the server; `kipu gc` and `kipu fsck` wait for it and print its report.

### Garbage collection

Deleting a branch or a model, or giving up on an upload, leaves files and revisions behind that nothing uses. They are removed in two steps, so that a mistake can still be undone:

1. A run marks everything that is unused. The server makes such a run once a day, and it removes nothing by default.
2. What has been marked for the grace period, 7 days, is due. `kipu gc` shows how much that is; `kipu gc --confirm` removes it. If something is used again in the meantime, it loses its mark.

| Key | Meaning |
| --- | --- |
| `[gc] grace_days` | Days between the mark and the removal. Defaults to 7; `0` makes everything unused due at once. |
| `[gc] automatic` | `true` lets the daily run remove what is due. Defaults to `false`. |

- A deleted branch takes the revisions with it that no other branch or tag leads to. A model that is only soft-deleted keeps all of its files.
- Files in a backend that the database does not know count as unused, too. **Never point two Kipu servers, or two backends of one server, at the same directory or bucket prefix**: each would remove the files of the other. Two sections with the same location stop the server at startup, but a second server cannot be detected.
- After restoring an older database, files pushed since that backup are unknown to it. Set `automatic = false` before you start the server, and do not confirm a run until you are sure that they are not needed.

### Integrity check

`kipu fsck` reads every stored file, hashes it and reports files that are missing, have the wrong size, are corrupt or cannot be read, with the models that use them. It changes nothing. `--quick` compares names and sizes only, and `--storage NAME` checks one backend. The command exits with an error when something is damaged, so it can run from a scheduler. A full check reads everything, which takes time and, on S3, may cost money.

To repair a damaged file, restore it from a copy of the backend. "Untracked" files are not damage: garbage collection removes them after the grace period.

### Moving models (planned)

`kipu migrate` moves a repository between backends.
