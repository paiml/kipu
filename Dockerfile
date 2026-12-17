# SPDX-License-Identifier: Apache-2.0
# Kipu server image.
#
#   docker build -t kipu .
#
# Stage 1 compiles the release binary with the Rust toolchain. Stage 2 is
# distroless: no shell, no package manager, and it runs as the nonroot user
# (UID 65532).
#
# The image has no configuration. Mount one at /etc/kipu/kipu.toml. Inside a
# container the listener must bind 0.0.0.0:8080 to be reachable through the
# published port; see deploy/kipu.example.toml and docs/operator-guide.md.
#
# Status: `kipu serve` runs the first-run unlock flow, sign-in, tokens, `/healthz`, `/_design` and the
# static assets. Models and the CLI client are not built yet. Checked on 2026-12-16: the image
# builds, is about 30 MB, starts as UID 65532 on a named volume and answers `/healthz`.

FROM rust:1-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p kipu \
 && install -m 0755 target/release/kipu /usr/local/bin/kipu \
 && mkdir -p /out/data

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /usr/local/bin/kipu /usr/local/bin/kipu
# Owned by the nonroot user so the server can write its database and blobs.
COPY --from=builder --chown=65532:65532 /out/data /data

VOLUME /data
EXPOSE 8080

# HEALTHCHECK is intentionally omitted. Distroless has no shell, curl or wget,
# so a Dockerfile health check cannot run in this image. Use an HTTP probe from
# the orchestrator against /healthz instead.

ENTRYPOINT ["kipu", "serve", "--config", "/etc/kipu/kipu.toml"]
