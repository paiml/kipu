# Architecture

Kipu is one Rust binary that serves a web interface, a versioned JSON API and a command-line client's counterpart. This page describes how it is put together and why it behaves the way it does. Operators should read the [operator guide](operator-guide.md) first.

## Principles

- **Sovereign by default.** The server makes no outbound request and sends no telemetry unless the operator configures one. Every feature works on an isolated network.
- **One API.** The web interface, the command-line client and third-party tools use the same `/api/v1` endpoints.
- **Immutable, content-addressed data.** A file is a blob named by its BLAKE3 digest. A revision is an immutable manifest of digests. Only named references (branches and tags) move.
- **Metadata and bytes are separate.** Accounts, permissions, manifests and references never depend on where blobs are stored.
- **Boring operations.** A single binary, SQLite by default or PostgreSQL, a plain TOML configuration file and ordinary backups.

## Crates

| Crate | Responsibility |
| --- | --- |
| `kipu-core` | Digests, ids, roles, visibility, the manifest format, signatures, the `.apr` header, name and path rules, URL helpers and wire types. No I/O. |
| `kipu-meta` | The `MetadataStore` trait, its SQLite and PostgreSQL implementations, migrations, the backup format and a conformance suite any implementation must pass. |
| `kipu-storage` | The `BlobStore` trait, the local and S3 backends and their shared conformance suite. |
| `kipu-api` | The HTTP service (axum): authentication, the JSON API, the upload and download paths, and the page handlers. |
| `kipu-web` | Server-rendered HTML (maud), the stylesheet and the small scripts the pages load. |
| `kipu-wasm` | The hashing code the browser uploader runs, compiled to WebAssembly. |
| `kipu-client` | The client library behind `kipu push` and `kipu pull`: resumable multi-part upload and a digest-verified local cache. |
| `kipu` | The binary: `kipu serve` and the command-line client. |

## Data model

A model lives at `{namespace}/{name}`. A namespace is an account's handle or an organization's. Its pages are under `/models/{namespace}/{name}`; the JSON API is under `/api/v1/models/{namespace}/{name}`.

- A **revision** is an immutable manifest: a list of paths with their digests and sizes, a parent, an author and a message. Its id is the digest of the canonical manifest bytes.
- A **reference** is a branch or tag pointing at a revision. Branches move only by an authorized push; a tag never moves.
- A **blob** is file bytes identified by its BLAKE3 digest (a SHA-256 is stored alongside). Identical files across repositories on one backend are stored once.

## Storage

Metadata lives in a SQLite file or a PostgreSQL database behind `MetadataStore`; blobs live in a named backend behind `BlobStore`. The local backend writes `{root}/blobs/blake3/{aa}/{bb}/{digest}`, through a temporary file that is hashed, synced and renamed into place, so a blob is never visible half written.

The S3 backend writes `{prefix}blobs/blake3/{aa}/{digest}` to one bucket. Small blobs are sent in one request. Larger ones use a multipart upload that is completed only after the digest of all the bytes matched, and is aborted otherwise. Clients never talk to the bucket: uploads and downloads pass through the server, which checks permissions and digests on the way.

Several backends can be configured. A repository is bound to one at a time, and all its files live there. The database records which backends hold each blob, so the same file in two repositories on different backends is stored on both, and a purge removes it from every one of them.

A **move** copies a repository's files to another backend while the repository stays in use. Each file is verified against its digest as it is written. Then one transaction checks that every file is there and binds the repository to the new backend. Files that were pushed during the copy make that check fail, and the copy runs again for them. The old copies stay until garbage collection removes them.

### Database

Both databases run the same statements, so they cannot drift apart: the few that differ, such as word search, are small helpers of each store. Writers queue in both, on SQLite by its write lock and on PostgreSQL by one advisory lock, so a check at the start of a transaction still holds when it commits.

One server runs on a database at a time, because jobs and the per-file locks live inside the server. On PostgreSQL a server holds a lock for as long as it runs, and a second one refuses to start.

A **backup** is a file of JSON lines, one per row, read in one snapshot while the server keeps running. It does not depend on the database it came from, so it can be restored into the other one.

### Search

What a model's default branch says about itself is copied to an index in the database after every push: its size, task, tags, library, license and the words of its card. The list of models, its totals and the sidebar counts are answered by queries over that index which apply the access rules themselves, so no number reveals a model that the caller may not see. A purge refreshes the index of the models that listed the file. At startup the server fills in what the index lacks.

The traits are the contract for further backends. Each blob backend must pass one shared conformance suite, and each database another: in-memory SQLite, SQLite in a file, and PostgreSQL (`scripts/postgres-conformance.sh`).

## Push and pull

A push uploads missing blobs first and commits the revision afterward.

1. The client hashes each changed file (BLAKE3 and SHA-256) and calls `preupload` with the digests. The server answers with the digests it lacks.
2. The client uploads those files in parts. Parts are idempotent and an upload session can be resumed.
3. The client calls `commit` with the new manifest, the target branch and the head it expects. The server checks every digest exists with the declared size, then writes the revision and moves the branch in one transaction. If the branch moved meanwhile it answers `409`. An `Idempotency-Key` makes a retry safe.

A pull reads the manifest at a revision, skips every digest already in the local cache and downloads the rest from `/models/{ns}/{name}/resolve/{revision}/{path}`, which supports `Range` and uses the blob digest as its `ETag`. The client verifies each digest.

A client names the protocol major version it speaks in the `Kipu-Protocol` header; a server refuses a version it does not speak instead of misbehaving.

### Hugging Face clients

The routes under `/hf` answer in the form the Hugging Face clients read, so existing scripts can download from Kipu. The layer only translates: access is decided by the same rules as `/api/v1`, and nothing under `/hf` can write.

- A commit id is the first 40 digits of the revision's digest. It always means that revision, never a branch of the same name.
- A model the caller cannot see answers like one that does not exist: 401 without a token, 404 with one.
- A View-only model is shown as gated. Its small text files can be read, other files answer 403, and their SHA-256 is left out of listings, as is that of purged files.
- A purged file stays listed, so that a download of the whole revision fails instead of being silently incomplete.
- Downloads and likes are not counted and are always 0. Every sort of the model list is by last update.

`scripts/hf-compat.sh` runs the current and an older release of the real client against a throwaway server.

### Signatures and provenance

A push can carry detached Ed25519 signatures. A signature covers the revision id, and through it every file digest, the author and the message, but not the model's name: a model can be renamed or moved to another namespace without losing its signatures.

Accounts and organizations register public keys. A key counts for a revision only when it belongs to the revision's author or to the organization that owns the model. What a signature is worth is worked out each time it is read, so a revoked key shows at once:

| State | Meaning |
| --- | --- |
| Verified | A key that counts signed this revision. |
| Revoked key | A key that counts signed it, and was revoked since. |
| Unknown key | The key is not registered, or belongs to someone else. |
| Invalid | A key that counts, but the signature does not match. |

An organization can require signatures. Its default branches and its tags then take only revisions with a verified signature, from everybody, instance administrators included. Everything else is refused with `403 signature-required`. Changes made in the browser have no signature, so they are refused on such a branch.

A manifest can also hold provenance: any JSON of up to 64 KiB. The model page shows `builder`, `base_models`, `datasets` and `training_config` by name, links the base models that the reader may see, and lists other keys as they are. Because it is part of the manifest, it is covered by the signature. Kipu records these statements; it does not check that they are true.

For `.apr` files the model page shows the header and the main metadata fields. It says when a file claims to be signed, but does not check that embedded signature.

## Identity and access

Access is decided by three inputs: who the caller is, the role they hold on the repository, and the repository's visibility. The API enforces all three; the pages only reflect the result.

- **Accounts** sign in with a password (Argon2id). A browser session is an `HttpOnly` cookie whose stored form is a hash, and every state-changing form carries a CSRF value. Repeated failures throttle a handle. An operator who has lost the only administrator's password resets it on the server host with `kipu admin reset-password`. That command writes to the database directly, so it needs no browser session, and it ends the account's sessions.
- **External sign-in** uses OpenID Connect: the authorization code flow with PKCE, a state and a nonce. ID tokens are accepted only with an RS256 or ES256 signature from the service's published keys. An account is linked to the issuer and subject of a person, never to an email address or a name, and linking asks for the account's password. An attempt is carried by a signed cookie that lasts ten minutes, so the server stores nothing for it. Memberships that follow the service's groups are marked as such, and one made or changed by hand is left alone.
- **Removal** reaches every way in. A suspension deletes the sessions and API tokens of the account in the transaction that suspends it, and each request checks that the account is active. For people of the sign-in service, the server redeems their refresh token every few minutes: `invalid_grant` suspends the account, and an account that nobody confirmed for a day is refused on every request. Refresh tokens are encrypted with a key made from the client secret, and backups leave them out.
- **API tokens** are `kipu_` plus random bytes, shown once and stored only as a SHA-256. Each has scopes (`models:read`, `models:write`, `models:admin`, `orgs:read`, `orgs:admin`, `tokens:manage`), an expiry and instant revocation.
- **Visibility** is one of Public, View-only, Internal and Private. A repository is Private unless its creator or the instance's default says otherwise, and a caller without access gets `404`, not `403`, so its existence is not revealed. View-only lets anyone read the card, tree and history, but serves no file bytes except small text files and the images the card shows.
- **Anonymous browsing** is on by default and can be turned off for the whole instance. One check after authentication then refuses every request without a signed-in caller, before any route runs, except signing in, the health check and the static files. The setting is read on each anonymous request, and a failure to read it refuses the request.
- **Organizations** own a namespace and have members, each an owner, a maintainer or a member (see the table below). An account joins by accepting an invitation, which is sent to its handle, or through a group of the external sign-in service. An organization always keeps one owner whose account is active, and it can be deleted only when it has no models, soft-deleted ones included.
- **Repository roles** are read, write and admin. An account or a team can be given one on a single repository, and the highest role counts. Teams belong to an organization and can hold roles only on its repositories; accounts outside the organization can be given a role directly. Roles are read from the database on every request, so taking one away works at once.
- **Instance administrators** use `/admin`: totals, the access settings of the instance, user management (add a user, grant or remove the administrator role) and the audit log. Nobody can change their own role, and the last administrator cannot be demoted. These pages accept a browser session only, never a token.

What an organization role allows:

| | Member | Maintainer | Owner |
| --- | --- | --- | --- |
| See the teams and who is in them | yes | yes | yes |
| Create a model in the namespace | if the organization allows it | yes | yes |
| Manage teams | no | yes | yes |
| Invite, remove and change the role of people | no | yes, except owners | yes |
| Edit the profile, delete the organization | no | no | yes |
| Admin role on every model | no | no | yes |

Maintainers and members see and change a private model only through a repository role. Whoever creates a model in an organization gets the admin role on it. Members can leave an organization or a team themselves, and leaving an organization removes the roles they held on its models. Each profile field and the member list has its own visibility: public, signed-in accounts or members.

### Personal data

An account can download what the registry stores about it as a JSON file, and erase itself. An instance administrator can do both for another account.

Erasing an account replaces its handle and display name with a pseudonym such as `deleted-user-42`, and deletes its email address, password, linked external sign-in, sessions, tokens, memberships and roles. Its signing keys are revoked. Its revisions stay and name the pseudonym, because a manifest holds the account's id and never its handle. The old handle becomes free. An account that still has models, is the only owner of an organization or is the last administrator has to settle that first.

The audit log is append-only: the database itself refuses to change an event, and to delete one before its retention has ended.

Sign-ins, signing key changes, personal data downloads and erasures, token and profile changes, organization, team and access changes, visibility changes, changes to the access settings of the instance, deletions, purges, garbage collections that removed something, integrity checks that found damage and user-management actions are written to an audit log.

## Lifecycle

- **Soft delete** hides a repository and keeps its name and data for a restore window.
- **Purge** removes the bytes of one file from the blob store for good, records a tombstone, and refuses the same bytes on a later push by default.
- **Garbage collection** removes revisions that no branch or tag leads to, and blobs that no revision lists. Reachability follows the parents of every revision, so history stays complete. A run first marks what is unused; only a mark older than the grace period allows a removal, and it is checked again in the transaction that gives the blob up. The database row goes before the bytes, so a crash leaves an unlisted file for the next run and never a listed file without bytes. A per-blob lock keeps a removal apart from an upload of the same bytes.
- **Integrity check** compares each backend with the database and re-hashes the files. It only reports.

Both run as jobs inside the server, as do moves, one at a time. A job that was running when the server stopped is shown as interrupted.

## Web interface

Pages are rendered on the server and work without JavaScript. Small scripts add the theme toggle, copy buttons, the browser uploader, the live preview of the card editor, the landing-page dust background and live search. All assets are served from the same origin under a strict Content Security Policy: no inline script or style, no remote fonts or images. Light and dark themes follow the system setting and can be switched by hand. The `/models` page lists the models the caller may see, a page at a time, newest first unless sorted by name or size, with a sidebar of categories, libraries, licenses and owners.

### Model card editor

People who may push can edit a model's `README.md` in the browser at `/models/{namespace}/{name}/edit`, either as a form (license, tags, languages and so on, and the Markdown body) or as plain text. The form rewrites only the lines of the fields that changed: comments, unknown keys, evaluation results and the order of the keys stay as they were. Front matter that the form cannot rewrite faithfully opens as text instead. Saving commits to the default branch like any push. If the branch moved in the meantime, nothing is saved and the page keeps what was typed.

## Security notes

- Files are served with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`; model-card HTML is sanitized.
- Files that can run code when loaded (for example pickles) are flagged on the model page.
- Names, revisions and paths are validated and normalized against traversal.
- A listener on a non-loopback address needs TLS in front of it.
- The metrics listener is optional and separate. It answers only `GET /metrics`, has no authentication and carries no caller-chosen values in its labels, so it belongs on loopback or a private network.
- Private signing keys never reach the server. Text that could be one is refused and not shown back.
- Passwords and API tokens are never stored in a recoverable form, and storage credentials come from environment variables or files, never from the database.

## Operations

The server has one listener for the pages and the API, and an optional second one for Prometheus. The container's health check runs `kipu healthcheck`, a client of `/healthz` that needs no shell, so the distroless image can use it. The release archive, the container image, the systemd unit and the compose stack (Kipu, PostgreSQL and a Caddy proxy) are described in the [operator guide](operator-guide.md).

## Quality

`make gate` is the contract for a change: formatting, clippy with warnings denied, no self-admitted debt markers, cyclomatic complexity of at most 10 per function (pmat), the tests, and `pmat enforce` on every crate. Parsers of untrusted input have coverage-guided fuzz targets in `fuzz/`. See [CONTRIBUTING.md](../CONTRIBUTING.md).
