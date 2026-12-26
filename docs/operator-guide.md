# Operator guide

This guide is for the person who runs a Kipu instance. For how the system works, see [architecture.md](architecture.md).

> **Status: pre-alpha.** Interfaces can still change before a 1.0 release, so read [Upgrades](#upgrades) before each one.

## Deployment modes

| Mode | Control plane | Blobs | Typical use |
| --- | --- | --- | --- |
| Single node | SQLite | Local folder | One workstation or laptop, fully offline. |
| Team | SQLite or PostgreSQL | S3-compatible or a mounted share, behind a reverse proxy | A lab or company on a private network. |
| Public | PostgreSQL | S3-compatible, optionally behind a CDN | An open instance whose public models anyone can browse. |

Either database works with either kind of storage.

Kipu makes no outbound network request unless the operator configures one (SSO, an S3 endpoint). There is no telemetry and no update check by default.

## Packaging

The repository defines four ways to run Kipu.

- **A release archive.** `make package` (or `scripts/package.sh`) builds the binary in the Rust version that `rust-toolchain.toml` pins, inside the builder image named in the [Dockerfile](../Dockerfile). It writes `dist/kipu-{version}-linux-{arch}.tar.gz` and `dist/SHA256SUMS` next to it. The archive holds the binary, the systemd unit, the example configuration, LICENSE and NOTICE. Nothing is published. Check the archive with `sha256sum -c SHA256SUMS`. Setting `SOURCE_DATE_EPOCH` fixes the timestamps.
- **A container image.** `docker build -t kipu .` builds it from the [Dockerfile](../Dockerfile). The runtime is distroless and runs as UID 65532. It has no shell and no package manager. Its health check is `kipu healthcheck`, so it needs no shell either. The image has no configuration: mount one at `/etc/kipu/kipu.toml`.
- **A systemd unit.** [deploy/kipu.service](../deploy/kipu.service) runs the server as an ephemeral unprivileged user with state in `/var/lib/kipu`. It has a commented install sequence at the top.
- **A compose stack.** [deploy/compose.yaml](../deploy/compose.yaml) runs Kipu, PostgreSQL 18 and Caddy. See [Compose stack](#compose-stack).

Both base images of the Dockerfile are pinned by digest. The PostgreSQL and Caddy images in the compose file are pinned the same way.

## Configuration

The server reads one TOML file. The example is [deploy/kipu.example.toml](../deploy/kipu.example.toml). The keys:

| Key | Meaning |
| --- | --- |
| `data_dir` | Runtime state directory. The unlock token is written under it. |
| `[server] listen` | Address to bind. Defaults to loopback, `127.0.0.1:8080`. |
| `[server] base_url` | Public address that users and clients see. |
| `[database]` | `url` and, for PostgreSQL, `password`; see [Database](#database). Defaults to the SQLite file `{data_dir}/kipu.db`. |
| `[retention]` | How long sessions and audit events are kept; see [Personal data](#personal-data). |
| `[notices]` | Links to a privacy notice, terms and an abuse contact; see [Personal data](#personal-data). |
| `[oidc]` | Sign-in with an external service; see [External sign-in](#external-sign-in). |
| `[gc]` | Garbage collection; see [Storage maintenance](#storage-maintenance). |
| `[limits]` | `view_only_text_bytes` (256 KiB), `soft_delete_days` (30) and `refuse_purged_reupload` (true). Each key is commented in the example. |
| `[metrics]` | Off unless the table is present. Opens a second listener that answers only `GET /metrics`; see [Health and metrics](#health-and-metrics). |
| `[bootstrap]` | Creates the first administrator at start, for containers; see [Automated setup](#automated-setup). |
| `[storage.<name>]` | A blob backend. `kind = "local"` needs `root`; for `kind = "s3"` see [S3-compatible storage](#s3-compatible-storage). A network share is a `local` backend; see [Network shares](#network-shares). When any backend is configured, one must be named `default`: new models use it unless told otherwise. |

Rules that apply to every key:

- Store no secrets in the file. Credentials come from an environment variable (`env:NAME`) or a file (`file:/path`), never from the database.
- A non-loopback listener needs TLS. Kipu serves plain HTTP, so put a TLS terminator in front; [Running behind a proxy](#running-behind-a-proxy) shows one.
- In a container the listener must be `0.0.0.0:8080`, so the published port can reach the process. The container reads its configuration from `/etc/kipu/kipu.toml`, which must be mounted because the image does not include one.

### Database

SQLite needs no setup: `url = "sqlite:///var/lib/kipu/kipu.db"`. Keep the file on a local disk, never on a network share, whose locks SQLite cannot rely on.

For PostgreSQL, create an empty database and a user that owns it:

```toml
[database]
url = "postgres://kipu@db.example.internal:5432/kipu?sslmode=verify-full"
password = "env:KIPU_DB_PASSWORD"
```

- `password` is `env:NAME` or `file:/absolute/path`, read at startup. An address that holds a password is refused.
- Set `sslmode=verify-full` unless the database is on the same machine. Without it, the connection falls back to an unencrypted one when the server offers no TLS.
- PostgreSQL 18 is the version Kipu is tested with.
- Run **one** Kipu server per database. A second one waits 30 seconds for the first to stop, then exits.

To change from one database to the other, stop the server, run `kipu backup`, point `[database]` at the new, empty database, run `kipu restore` and start the server again. The files are not touched.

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
- A model's backend is chosen when it is created (in the browser, or with `kipu model create --storage archive`) and can be changed later; see [Moving models](#moving-models). Do not rename or remove a backend that models use: their files stop being served until it is back.
- Missing or malformed credentials stop the server at startup. A bucket that cannot be reached does not. Check it under **Administration**, **Storage** (`/admin/storage`), which shows whether each backend answers and how much it holds.

### Network shares

Mount the share with the operating system and use it as a local folder. Kipu is tested on SMB 3 (Samba); NFS is not tested.

```toml
[storage.nas]
kind = "local"
root = "/mnt/models/kipu"
```

- Only stored files belong on the share. Keep `data_dir` and the SQLite database on a local disk.
- The user that runs Kipu must be able to create, rename and delete files there. With the systemd unit, add the folder to `ReadWritePaths=` and `RequiresMountsFor=`.
- Kipu refuses to start when the database lists files on a local backend whose folder holds none, because the share is then probably not mounted. If the files are really lost, create the folder `blobs/blake3/00` under `root` to start anyway.

## Running behind a proxy

Kipu serves plain HTTP. A reverse proxy in front of it terminates TLS, serves the public name and passes requests on. [deploy/Caddyfile](../deploy/Caddyfile) is a complete example. Keep Kipu's own listener on loopback, or on a network that only the proxy can reach.

- **`base_url`** is the address people type, with `https://`. Kipu builds links and problem type URLs from it, so it must match the public name. A wrong value gives wrong links, not errors.
- **Body size.** Kipu accepts JSON requests up to 64 MiB. A file is sent in parts, each one a request of its own, so no single request holds a whole file. The proxy's limit has to cover one part and the largest JSON request. The example sets no limit, which is Caddy's default.
- **Buffering.** The proxy should pass uploads and downloads through as they arrive. The example sets `request_buffers 0` for the request body and `flush_interval -1`, so each response chunk is sent at once.
- **Timeouts.** Kipu sets no timeout on a request. The example sets read and write timeouts to `0`, so a long upload or download is not cut off by an idle timer. The cost is that a slow client can hold a connection open for as long as it likes. Limit that at the network edge, or set timeouts that fit your slowest expected transfer.
- **Certificates.** Caddy obtains and renews certificates for public names by itself. For a name that only your network resolves, change the Caddyfile as the Caddy documentation describes.

## Compose stack

[deploy/compose.yaml](../deploy/compose.yaml) runs three services: Kipu, PostgreSQL 18 and Caddy. Only Caddy publishes ports, 80 and 443 by default. Kipu and PostgreSQL sit on a network without a route out, and Kipu's root file system is read-only, with `/tmp` in memory, all capabilities dropped and no new privileges. Its data is in the volume `kipu-data`, and the database in `postgres-data`.

1. **Make the two secret files.** Put each password on one line in `deploy/secrets/` (or the directory named by `KIPU_SECRETS_DIR`): `kipu-db-password`, the password of the database role `kipu`, and `kipu-admin-password`, the password of the first administrator. Keep them out of version control.
2. **Let Kipu read them.** Kipu runs as UID 65532, and compose cannot set the owner or mode of a file secret. Do it by hand: `sudo chown 65532:65532` and `chmod 0400` on both files.
3. **Set the address.** Edit `base_url` in [deploy/kipu.compose.toml](../deploy/kipu.compose.toml). That file is the Kipu configuration, mounted read-only. Compose does not substitute variables into it, so `base_url` is typed by hand. Put the same host name in `KIPU_SITE`, in the environment or in a `.env` file next to `compose.yaml`. Use `http://localhost:80` for a test without certificates.
4. **Start.** `docker compose -f deploy/compose.yaml up -d --build`. Check it with `docker compose -f deploy/compose.yaml ps`: the `kipu` service shows `healthy` once the health check passes. The first start creates the administrator named in `[bootstrap]`, the handle `founder`, with the password from its secret file. Later starts do not create another.
5. **Make a token and check the instance.** On the host, with the `kipu` binary:

   ```sh
   token="$(docker compose -f deploy/compose.yaml exec -T kipu kipu admin token \
     --config /etc/kipu/kipu.toml --handle founder --name ops --scope models:admin --days 1)"
   KIPU_ENDPOINT=https://kipu.example.internal KIPU_TOKEN="$token" kipu smoke
   ```

   `kipu smoke` pushes and pulls a file of 64 MiB and stops at the first failing step.

Restarting the stack with `docker compose restart` restarts every service at once. Kipu may exit once while PostgreSQL is still starting, and its restart policy then brings it back. Kipu has no route out of the stack. An S3 backend or a sign-in service outside the host needs a network for Kipu that the file does not provide, so add one to `compose.yaml` on purpose.

## First run

On the first start with an empty data directory:

1. The server generates a one-time unlock token and writes it to `{data_dir}/secrets/initial-admin-token` with mode 0600. It prints the token once to the startup log. Read it from the log, or from the file while setup is open.
2. Until setup finishes, every route except the unlock page and `/healthz` answers `503` (`setup-required`). A newly exposed instance cannot be used by a remote visitor.
3. The first browser visit asks for the token.
4. A short wizard follows. It creates the first administrator (handle, email and password), confirms the base URL, sets whether anonymous access is on (default on, see [Who can browse](#who-can-browse)), sets who may create organizations (default: administrators only) and sets the default visibility of new repositories (default: Private).
5. On completion the token file is deleted, and the unlock page is disabled for the life of the instance.

Running Kipu on one's own machine uses the same flow with the default loopback address. To move to a team server later, change the bind address and base URL and add a TLS terminator. Data, accounts and repositories carry over unchanged.

### Automated setup

Containers and CI can skip the wizard in either of two ways. Both mark setup complete. The administrator's email is `{handle}@localhost` until it is changed, because the command has no email option. `admin` is a reserved namespace and cannot be a handle.

- `kipu admin bootstrap --handle {handle} --password-file {path}`
- A `[bootstrap]` section in the configuration, with the same keys (`handle`, `password_file`). See the commented example in `deploy/kipu.example.toml`.

### Who can browse

By default, anyone who can reach the server can browse and download **public** models without signing in, and can see the pages of View-only ones. Internal models need a sign-in, and private models show only to people with a role on them; to anyone else they do not exist.

To make everyone sign in first, open **Administration > Overview** and untick **Allow anonymous access**, or untick it in the setup wizard. This works at once and covers pages, search, the API, downloads and the Hugging Face routes. Browsers are sent to the sign-in page, and programs get `401` until they send an API token. Only the sign-in pages, `/healthz` and the static files of the interface stay open. A model marked Public is then visible to everyone with an account.

The same form sets the **default visibility** of new models, which applies when their creator does not choose one: Public, View-only, Internal or Private. It starts as Private, and changing it leaves existing models as they are.

Both changes are written to the audit log as `instance.access`. Instances set up before this setting took effect stay open to visitors after an upgrade, whatever was chosen in the wizard, so untick the box there if you want everyone to sign in. Their default visibility does take effect with the upgrade.

### Organizations

Setup asks who may create organizations: instance administrators only, or any account. Whoever creates one becomes its owner and runs it from then on: people join by accepting an invitation, and roles are managed under `/orgs` or with `kipu org`, `kipu team` and `kipu model access`. An instance administrator can manage every organization, for example when its only owner has left. An organization can be deleted once it has no models left. A soft-deleted model still counts until an instance administrator removes it for good with `DELETE /api/v1/admin/models/{namespace}/{name}`.

### Signed revisions

People sign what they push with an Ed25519 key of their own:

```sh
kipu key generate signing.pem                       # the private key stays in this file
kipu key add signing.pem --name laptop              # registers the public half
kipu push ./model --to acme/bert --sign-key signing.pem
kipu sign acme/bert@main --key signing.pem          # signs a revision that is already there
```

- The API token that registers a key needs the scope `tokens:manage`, or `orgs:admin` for a key of an organization.
- Keys are also managed in the browser, under Signing keys in the account menu and on the Keys tab of an organization. With `--org acme`, an owner registers a key for the organization, which then counts for every revision of its models, whoever pushes it. That suits a build server.
- An organization's owner can turn on **Require signed revisions** in its settings. Unsigned pushes to default branches and unsigned tags are then refused. Revisions from before stay where they are.
- Revoking a key changes how its earlier signatures are shown, and they no longer satisfy that setting. The revisions stay available.
- `--provenance FILE` stores a JSON file in the revision that says how the model was made, for example `{"builder": "ci 4711", "base_models": ["acme/base"], "datasets": ["acme/text"]}`.

### External sign-in

People can sign in with an OpenID Connect service such as Keycloak, Dex, Authentik, Entra ID or Okta, next to or instead of a password. Register Kipu there as a confidential web client with the redirect address `{base_url}/login/oidc/callback`, then add:

```toml
[oidc]
issuer = "https://id.example.org/realms/acme"   # exactly as the service writes it
client_id = "kipu"
client_secret = "file:/run/secrets/kipu-oidc"   # or env:NAME
name = "Acme SSO"                               # the name on the button
accounts = "existing"                           # or "create"
scopes = ["openid", "profile", "email", "groups"]
groups_claim = "groups"
check_minutes = 5                               # how often to ask whether people still have access

[oidc.groups]
"ML people" = "acme/research"                   # group = "organization/team"
```

- **`accounts`** decides about people whose sign-in opens no account yet. With `existing`, the default, they are refused, and people with an account link the service themselves under **Linked sign-in** in the account menu. With `create`, they get an account without a password, so everybody whom the service lets through can enter.
- **An account is never found by its email or handle.** Somebody who has a password account and signs in with the service under `create` gets a second account, unless they linked the service first.
- **Groups** put people in teams at each sign-in, and in the team's organization as members. Kipu does not create the organization or the team; a missing one is logged. When a group is gone at the next sign-in, the person leaves the team, and leaves the organization with it unless somebody added them to another of its teams or changed their role there by hand. The service cannot make anybody an instance administrator.
- **Removing a person at the service removes their access here.** Kipu asks the service about every person each `check_minutes` (default 5, from 1 to 720). When it refuses somebody, their account is suspended, and their sessions and API tokens are deleted, also when the account has a password. Groups are followed at each check as well. Some services also refuse after a password reset or a revoked consent. A new sign-in then opens the account again, but the tokens stay deleted.
- **Without an answer, access ends after a day.** The check needs a refresh token, which Kipu asks for with the scope `offline_access`. If the service gives none, or cannot be reached, sessions and API tokens stop working 24 hours after the last confirmation, and work again after the next sign-in. Administrators with a password are exempt, so that somebody can get in.
- The last administrator is never suspended by the service. Their sessions and tokens are deleted, and an error is logged.
- The issuer needs `https://`, except on this machine. For a private certificate authority, set `ca_file` to its PEM file. A secret or certificate file that cannot be read stops the start; a service that is down does not, and password sign-in keeps working.
- Keep at least one administrator with a password, for the day the service cannot be reached.

### Removing people

An administrator suspends an account under **Administration, Users**. It takes effect at once: every session ends, every API token is deleted, and uploads in progress stop. **Let in again** lifts it, but the person has to create new tokens. A sign-in with the external service does not lift a suspension made by an administrator. Models and revisions stay, and [erasing](#personal-data) the account is a separate step.

A backup holds the accounts and tokens of its day. After restoring one, suspend the people again who were removed since.

### Hugging Face tools

People can point the Hugging Face tools at this server. Nothing needs to be configured, and the server never contacts huggingface.co.

```sh
export HF_ENDPOINT=https://kipu.example.org/hf
export HF_TOKEN=kipu_...            # an API token with the scope models:read
hf download acme/classifier
```

Set `HF_HUB_DISABLE_TELEMETRY=1` on the client to stop the usage reports of its own library. Uploads go through `kipu push` or the browser. While `HF_ENDPOINT` is set, models are looked up on this server only.

### Lost administrator password

Run this on the server's host, as a user that can read the configuration and the database:

```sh
kipu admin reset-password --handle ada --password-file /root/ada-password --config /etc/kipu/kipu.toml
```

- The new password is read from `--password-file`, one line. The file must be a regular file that only its owner can read (mode 600), not a link. `--password-file -` reads standard input instead, which keeps the password out of files and shell history. The password is never printed, logged or given as an argument.
- The rules are those of the settings page: at least 12 characters, at most 1024 bytes.
- It ends every session of the account at once. API tokens are **kept** by default, and the command says how many there are. Add `--revoke-tokens` to delete them too.
- An account that is suspended stays suspended, and the command says so.
- It works on the database directly and may run while the server runs. It does not need the server to be reachable.
- The new password works at once, also after too many failed attempts with the old one.

The audit log records `account.reset_password` with the actor `operator`, and the number of sessions ended and tokens kept or revoked. It holds no password.

In a compose stack, the server runs in a container with no shell. Pipe the password into the command:

```sh
read -rs password
printf '%s\n' "$password" | docker compose -f deploy/compose.yaml exec -T kipu \
  kipu admin reset-password --handle founder --password-file - --config /etc/kipu/kipu.toml
unset password
```

The file `kipu-admin-password` is read only at the first start. After a reset it no longer holds the administrator's password, so do not rely on it.

Physical or shell access to the host is the root of trust, as with a CI server.

## Backups and restore

A backup has two parts: the database, and the files of each storage backend.

```sh
kipu backup --output /backups/kipu.jsonl     # the database, while the server runs
```

- Run it on the server's host as the user that runs the server. It reads the same configuration file (`--config PATH` for another one). `--output -` writes to standard output, and `--force` replaces an existing file.
- **Treat the file as a secret.** It holds password hashes, token hashes and two-factor secrets. It is created readable by its owner only.
- Copy the files **after** the database backup. Files never change once stored, so any ordinary copy or storage replication is safe, and a copy made later holds every file the database knows. Garbage collection is the exception: with `[gc] automatic = true`, or if you confirm a run between the two copies, a file may be gone.

To restore:

1. Stop the server. Put the files of each backend in place.
2. Point the configuration at an empty or missing database, and set `[gc] automatic = false`.
3. Run `kipu restore /backups/kipu.jsonl`. It refuses a database that holds data, and a damaged or incomplete backup changes nothing. The backup must come from the same schema version; use the `kipu` version that wrote it, then upgrade.
4. Start the server and run `kipu fsck`, which reports any file that is missing.

Everybody has to sign in again after a restore. API tokens keep working.

## Personal data

Kipu stores for each account its handle, display name, email address, password hash, sessions (with browser name), tokens, signing keys, linked external sign-in, memberships and roles, and the audit events it caused.

```toml
[retention]
session_days = 7     # how long a sign-in lasts, 1 to 365 days
audit_days = 365     # how long audit events are kept; 0, the default, keeps them for good

[notices]
privacy_url = "https://example.org/privacy"
terms_url = "https://example.org/terms"
abuse_contact = "abuse@example.org"
```

- The links appear in the footer of every page and on the sign-in page. A link that is not set is not shown.
- People find **Your data** in the account menu: a download of everything stored about them, and the form that erases the account. An instance administrator finds the same for each account under Administration, Users.
- An erasure cannot be undone. It is refused while the account has models, is the only owner of an organization or is the last administrator. Models that were deleted and could still be restored are removed for good.
- **What an erasure does not reach.** Audit events from before it can still name the old handle until `audit_days` has passed. Text that people wrote themselves, such as commit messages and model cards, is not searched. Backups made earlier hold the account, and restoring one brings it back, so repeat the erasure after a restore.

## Upgrades

Migrations are forward-only: to go back, restore a backup into an empty database with the version that wrote it, then upgrade again. So back up first.

1. **Back up.** Write the database with `kipu backup --output FILE`, run as the server's user, and copy the stored files after it (see [Backups and restore](#backups-and-restore)). In a compose stack, stream it to the host from the container: `docker compose -f deploy/compose.yaml exec -T kipu kipu backup --config /etc/kipu/kipu.toml --output - > kipu-backup.jsonl`, with a `umask 077` set first, because the backup is a secret.
2. **Install the new version.** For the systemd unit, install the new archive's binary to `/usr/local/bin/kipu` and keep the configuration. For the compose stack, `docker compose -f deploy/compose.yaml build kipu`. Compare the example configuration in the new archive with yours: every key is commented there with its default.
3. **See what will change.** `kipu migrate-db --check --config /etc/kipu/kipu.toml` lists the pending migrations and changes nothing. Its exit status is an error when there are any.
4. **Start.** The migrations run as the server starts. To apply them without starting the server, run `kipu migrate-db --config /etc/kipu/kipu.toml`. Restart the unit with `systemctl restart kipu`, or the stack with `docker compose -f deploy/compose.yaml up -d`.
5. **Check.** `kipu healthcheck --config /etc/kipu/kipu.toml` should exit 0. Then `kipu fsck --quick` compares the stored files with the database by name and size, and `kipu smoke`, with `KIPU_ENDPOINT` set to the public address and `KIPU_TOKEN` to a token of an administrator, runs a push and a pull.

PostgreSQL is pinned to version 18 in the compose file. A move to another major version is not an upgrade of Kipu: use `kipu backup` and `kipu restore` into a new, empty database, as described under [Database](#database).

## Health and metrics

### Health

`GET /healthz` answers `200` with the status and the version, during setup and after it. It needs no sign-in. Until setup is complete, every route except the unlock page, `/healthz` and the static files answers `503`.

`kipu healthcheck` asks the same question from the command line:

```sh
kipu healthcheck --url https://kipu.example.org     # the base address, /healthz is added
kipu healthcheck --config /etc/kipu/kipu.toml       # without --url, the listen address of the configuration
```

- Exit status 0 means `200`. Anything else exits 1 and prints one line on standard error.
- It waits at most 3 seconds, does not follow redirects, uses no proxy and sends no token.
- Without `--url`, the configuration is read the way `serve` reads it. An unspecified listen address (`0.0.0.0` or `::`) is replaced with the loopback address.
- The container image runs it every 30 seconds as its health check, with the configuration at `/etc/kipu/kipu.toml`. The systemd unit lists it in its header for manual checks. Orchestrators with HTTP probes can use `/healthz` directly.

Logs go to standard error as text. `RUST_LOG` sets the filter, and the default is `info`.

### Metrics

Metrics are off by default. Turning them on opens a second listener that answers only `GET /metrics`, in the Prometheus text format 0.0.4:

```toml
[metrics]
listen = "127.0.0.1:9090"     # the default when the table is present
```

- Every other path or method on that listener answers `404`. `/metrics` on the public listener answers `404` as well.
- The listener has no authentication. Bind it to loopback or to a private network, and do not publish its port. If it cannot bind, Kipu stops at start. In the container, set `listen = "0.0.0.0:9090"` and keep the port on the internal network, so that a scraper on that network can reach it.
- Labels never hold a path, a handle, a model name or anything else a client chooses.

| Series | Meaning |
| --- | --- |
| `kipu_http_requests_total{method,status}` | Responses sent. `method` is GET, HEAD, POST, PUT, PATCH, DELETE or OTHER. `status` is the class `2xx` to `5xx`. |
| `kipu_http_request_duration_seconds` | Histogram, without labels, of the time until the response headers are sent. Buckets: 0.005, 0.025, 0.1, 0.5, 1, 5 and 30 seconds. |
| `kipu_http_requests_in_flight` | Requests being answered now. |
| `kipu_build_info{version}` | Always 1. |
| `kipu_database_up` | 1 when the database answers, 0 when it does not or takes longer than 5 seconds. |
| `kipu_accounts`, `kipu_models`, `kipu_stored_bytes` | Instance totals, read at scrape time and reused for 15 seconds. They are omitted while the database is down. |

A scrape answers `200` even when the database is down, so `kipu_database_up` is the series to alert on. Requests that are dropped before a response is written are not counted.

A Prometheus scrape job for a listener on loopback:

```yaml
scrape_configs:
  - job_name: kipu
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

## Storage maintenance

Three jobs look after stored files: garbage collection, the integrity check and moves. Instance administrators start them under **Administration**, **Maintenance** (`/admin/jobs`), where every run and its report is listed, or from the command line with a token that has the `models:admin` scope and is not limited to some namespaces. One job runs at a time, on the server; `kipu gc`, `kipu fsck` and `kipu model move` wait for it and print its report.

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

### Moving models

`kipu model move ada/bert --to archive` moves a model to another configured backend. The model's **Settings** page offers the same to instance administrators.

- The model stays readable and people can push to it during the move. If one file cannot be copied, the model stays where it was, and the next try skips the files that are already there.
- An upload that is running at the moment of the switch is refused and has to be sent again; `kipu push` can simply be repeated.
- The old copies are removed by garbage collection after the grace period, so a move needs room on both backends until then.
- If the server stops during a move, start the move again.

## Checklist before opening to others

Work through this before people outside your team get an address.

- [ ] The public address is `https://`, the `base_url` names it, and only the proxy's ports are reachable from outside. Kipu's listener is on loopback or on the proxy's network.
- [ ] The metrics listener, if it is on, is bound to loopback or a private network and is not published.
- [ ] Every secret file (`file:` values, the compose secrets, the password files) is readable only by the user that needs it, and is not in version control.
- [ ] There is an administrator with a password, not only accounts from a sign-in service, so that you can get in when that service is down.
- [ ] `[retention]`, `[notices]` and the abuse contact are set, so that the footer and **Report content** lead somewhere.
- [ ] The choices of the setup wizard are the ones you want: anonymous access (on by default, so public models are open to anyone who can reach the server), who may create organizations (administrators only by default) and the default visibility of new repositories (Private by default).
- [ ] `[gc] automatic` is a decision you made on purpose. With `false`, someone runs `kipu gc --confirm` or uses the Maintenance page.
- [ ] Backups run on a schedule, the files are copied after the database backup, and a restore into a scratch database has been tried.
- [ ] `kipu fsck --quick` runs on a schedule, and `kipu healthcheck` or an HTTP probe on `/healthz` watches the instance.
- [ ] The instance has its own data directory and database. Two servers never share a directory, a bucket prefix or a database.
