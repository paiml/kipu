<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/kipu-logo-dark.gif">
    <img src="docs/images/kipu-logo-light.gif" alt="The Kipu mark: a ring draws itself, then two cords drop and three knots pop in. The animation repeats." width="128" height="128">
  </picture>
</p>

<h1 align="center">Kipu</h1>

<p align="center">
  <strong>Sovereign AI for the models you host.</strong><br>
  Your weights, your storage, your rules: no outbound calls, no telemetry, and nothing leaves your network unless you say so.
</p>

<p align="center">
  <a href="https://github.com/paiml/kipu/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/paiml/kipu/ci.yml?branch=main&amp;label=tests&amp;logo=github" alt="Tests: status of the CI workflow on main"></a>
  <a href="https://github.com/paiml/kipu/actions/workflows/fuzz-nightly.yml"><img src="https://img.shields.io/github/actions/workflow/status/paiml/kipu/fuzz-nightly.yml?label=fuzz&amp;logo=github" alt="Fuzz: status of the nightly fuzz workflow"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/rust-1.94%2B-orange?logo=rust" alt="Minimum supported Rust version: 1.94">
</p>

Kipu (Model Registry and Operations) is a self-hosted registry for machine-learning models. Organizations publish versioned model repositories, and people push and pull them through authenticated APIs. The bytes live on storage the operator owns.

Kipu runs as one Rust binary. The control plane (accounts, permissions, manifests, references) is kept apart from blob storage, so storage can move without touching identity or access control. See [docs/architecture.md](docs/architecture.md) for how it fits together.

## Status

**Pre-alpha.** What works today:

- First-run setup, sign-in, personal API tokens, account settings, and an administration area (totals, users and roles, audit log).
- Sign-in with an OpenID Connect service, with teams that follow its groups. Removing somebody there, or suspending them here, deletes their sessions and API tokens.
- Hosting models: create one in the browser or with `kipu model create`, push a directory with `kipu push` (resumable, multi-part, content-addressed), pull it with `kipu pull`, and read its card, files, history and revisions in the browser. Files can also be added, and the model card edited, in the browser.
- Organizations with members, invitations and teams, and roles on single models for accounts and teams, in the browser or with `kipu org`, `kipu team` and `kipu model access`.
- Branches and tags, visibility levels (including View-only), soft delete with restore, purging a file's bytes, garbage collection of unused files and an integrity check of the stored ones.
- Browsing and searching models by name and by the words of their cards, in the browser or with `kipu ls`, with a sidebar of categories, libraries, licenses and owners.
- Signed revisions with registered Ed25519 keys, which an organization can require, provenance on the model page, and the header of `.apr` files.
- A download of everything stored about an account, its erasure, retention periods, and links to your privacy notice and terms.
- Downloads with the Hugging Face tools: `HF_ENDPOINT=https://{your server}/hf` makes `hf download`, `huggingface_hub` and `transformers` read from Kipu, with a Kipu API token as `HF_TOKEN`.
- Blobs on a local path or in an S3-compatible bucket, chosen per model. A model can be moved to another backend later.
- SQLite or PostgreSQL for the metadata, with backup and restore on either.
- Operations: a password reset on the server host, `kipu healthcheck` and `/healthz`, optional Prometheus metrics on their own listener, a release archive, a container image with a health check, a systemd unit, and a compose stack with PostgreSQL and Caddy in front.

## Try it

```sh
scripts/demo.sh        # a throwaway instance on http://127.0.0.1:8080 with sample models
```

It signs in as `ada`, creates a token and pushes four sample models with the command-line client, then waits. The password and token are printed at the end. `kipu smoke` checks a running instance end to end.

## Quick start

Requirements: Rust 1.94 or newer. `rust-toolchain.toml` pins the release the project is built and tested with, and rustup installs it for you.

```sh
cargo run -p kipu -- serve
```

This starts the server on `127.0.0.1:8080` with a `./data` directory and no configuration file. On the first run:

1. The server writes a one-time unlock token to `{data_dir}/secrets/initial-admin-token` (mode 0600) and prints it once to the log.
2. Until setup finishes, every route except the unlock page and `/healthz` answers `503`.
3. The first visit asks for the token, then a short wizard creates the first administrator and confirms the base URL and defaults.
4. Setup completion deletes the token file and disables the unlock page for the life of the instance.

Containers and CI can skip the wizard with `kipu admin bootstrap --handle {handle} --password-file {path}`. See [docs/operator-guide.md](docs/operator-guide.md) for configuration and operations.

## Layout

The workspace has eight crates: `kipu-core` (shared types and rules), `kipu-meta` (metadata store), `kipu-storage` (blob store), `kipu-api` (HTTP service), `kipu-web` (pages and assets), `kipu-wasm` (browser hashing), `kipu-client` (client library) and `kipu` (the binary). [docs/architecture.md](docs/architecture.md) describes each.

## Development

```sh
make gate      # format, clippy, debt markers, complexity, tests, pmat enforce
make cov       # line coverage floor
make fuzz      # coverage-guided fuzz targets
make deny      # dependency advisories and licenses
```

Install pmat once with `cargo install pmat --locked`. [CONTRIBUTING.md](CONTRIBUTING.md) lists the quality bar and the sign-off requirement, and [.github/workflows/ci.yml](.github/workflows/ci.yml) runs the same checks.

## Container image

```sh
docker build -t kipu .
```

The image is multi-stage and based on distroless `cc-debian12:nonroot`; CI builds it and checks that it answers `/healthz`. Its health check is `kipu healthcheck`. The [Dockerfile](Dockerfile) documents the expected configuration mount.

`deploy/compose.yaml` runs Kipu with PostgreSQL 18, and Caddy in front for TLS. `make package` writes a release archive to `dist/`. The [operator guide](docs/operator-guide.md) covers both.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Every source file carries an SPDX identifier.
