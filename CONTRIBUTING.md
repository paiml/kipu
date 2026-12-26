# Contributing to Kipu

Thank you for working on Kipu. How the system fits together is in [docs/architecture.md](docs/architecture.md). For a change that alters behavior or scope, open an issue first so the approach can be agreed before the code is written.

## Sign-off (Developer Certificate of Origin)

Contributions use the [Developer Certificate of Origin 1.1](https://developercertificate.org/). Every commit must end with a `Signed-off-by:` line that matches the commit author:

```sh
git commit -s -m "Describe the change"
```

By signing off, you certify that you have the right to submit the work under the Apache License 2.0 of this project.

## Before you open a pull request

Run the full gate locally. It is the same sequence CI runs:

```sh
make gate      # fmt-check, lint, satd, complexity (pmat), comply (pmat), test, enforce (pmat)
make cov       # line coverage, 95 percent floor
make deny      # cargo-deny: advisories, licenses, bans, sources
```

Use the pmat version that CI pins in `scripts/ci-tools.sh`, because another version runs other checks: `cargo install pmat --locked --version 3.48.3`.

The quality bar:

- Warnings are errors (`cargo clippy --workspace --all-targets -- -D warnings`).
- Cyclomatic complexity is at most 10 per function, enforced by `pmat quality-gates` through `.pmat-gates.toml`. Cognitive complexity is at most 15, and a function is at most 60 lines (`clippy.toml`).
- `make comply` (`pmat comply check`) must pass. Its limits are in `.pmat-gates.toml`, and the checks that are turned off are in `.pmat.yaml`, each with the reason. Fix a finding instead of adding an exemption, unless the check is wrong.
- `make enforce` (`pmat enforce extreme`) must pass for every crate: each file keeps a technical-debt grade of at least 90, which in practice means small functions and files that are not dominated by one huge module, and no block of 10 or more identical lines appears twice. Large test suites belong in a `tests.rs` beside the module.
- Parsers and validators of untrusted input get a fuzz target in `fuzz/` (`make fuzz`), and a fuzz finding becomes a regression test and a seed.
- Self-admitted technical debt markers are not allowed in Rust sources. `make satd` checks this, so fix the problem or open an issue instead of leaving a marker in code.
- `unwrap`, `expect` and `panic!` are not allowed outside tests. Return errors.
- A change under `/hf` must pass `scripts/hf-compat.sh`, which runs the real Hugging Face clients. It needs `uv` and network access to fetch them.
- Every source file starts with `// SPDX-License-Identifier: Apache-2.0`.
- Public items have a one-line doc comment. Each module has a module-level doc comment.
- A change includes its tests, including negative cases.
- Do not add a dependency without a reason you can state in the pull request. Prefer crates already in the workspace; `make deny` checks licenses and advisories.

## Continuous integration

CI runs on the organization's self-hosted runners. A pull request is mergeable when the status check named `gate` passes; it passes only when every job in `.github/workflows/ci.yml` passed. The jobs are `make gate` split in parallel, plus the container image (which is also smoke-tested and driven from a real Chromium in a container, so the runners need no browser), the uploader module, a short fuzz run and the minimum supported Rust version. The first job to fail cancels the rest of the run. Line coverage is measured on version tags and manual runs.

CI is built so that a change somewhere else does not fail your pull request:

- The Rust release is pinned in `rust-toolchain.toml`, and pmat, cargo-llvm-cov, cargo-fuzz and cargo-deny by exact version in `ci.yml`. The `toolchain-ceiling` workflow lints on the current stable every night, so a new release shows up there first. To move the pin, change the version, run `make gate`, and rebuild the uploader module with `scripts/build-wasm.sh`.
- The shared lint and test workflow is pinned to a commit, and GitHub Actions are pinned to commits that Dependabot bumps weekly. Moving a pin is its own pull request.
- Pull requests from forks do not run on the organization's machines; a maintainer pushes the branch to this repository.

## Language

The interface, API messages, command-line output and documentation are written in English. There is no localization framework in v1.
