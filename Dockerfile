# SPDX-License-Identifier: Apache-2.0
# Kipu server image.
#
#   docker build -t kipu .
#
# Stage 1 compiles the release binary with the Rust toolchain that rust-toolchain.toml pins.
# Stage 2 is distroless: no shell, no package manager, and it runs as the nonroot user
# (UID 65532).
#
# The image has no configuration. Mount one at /etc/kipu/kipu.toml. Inside a container the
# listener must bind 0.0.0.0:8080 to be reachable through the published port. See
# deploy/kipu.example.toml, deploy/compose.yaml and docs/operator-guide.md.
#
# Both base images are pinned by digest. To move one, pull the new tag, read its digest and
# change the FROM line here. scripts/package.sh reads the builder line from this file.

FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS builder
WORKDIR /src

# Dependencies first. The manifests and empty crate roots go in before the sources, so the
# third-party crates compile once and stay cached until a manifest or Cargo.lock changes.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/kipu-core/Cargo.toml crates/kipu-core/
COPY crates/kipu-storage/Cargo.toml crates/kipu-storage/
COPY crates/kipu-meta/Cargo.toml crates/kipu-meta/
COPY crates/kipu-web/Cargo.toml crates/kipu-web/
COPY crates/kipu-api/Cargo.toml crates/kipu-api/
COPY crates/kipu-client/Cargo.toml crates/kipu-client/
COPY crates/kipu-wasm/Cargo.toml crates/kipu-wasm/
COPY crates/kipu/Cargo.toml crates/kipu/
RUN for c in kipu-core kipu-storage kipu-meta kipu-web kipu-api kipu-client kipu-wasm; do \
      mkdir -p "crates/$c/src" && touch "crates/$c/src/lib.rs"; \
    done \
 && mkdir -p crates/kipu/src && echo 'fn main() {}' > crates/kipu/src/main.rs \
 && cargo build --release --locked -p kipu \
 && rm -rf crates/*/src

# The real sources. Their timestamps are set to now, so cargo rebuilds the workspace crates
# and not only the stubs.
COPY . .
RUN find crates -name '*.rs' -exec touch {} + \
 && cargo build --release --locked -p kipu \
 && install -m 0755 target/release/kipu /usr/local/bin/kipu \
 && mkdir -p /out/data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

LABEL org.opencontainers.image.title="Kipu" \
      org.opencontainers.image.description="Kipu model registry server" \
      org.opencontainers.image.source="https://github.com/paiml/kipu" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /usr/local/bin/kipu /usr/local/bin/kipu
COPY LICENSE NOTICE /usr/share/doc/kipu/
# Owned by the nonroot user so the server can write its database and blobs.
COPY --from=builder --chown=65532:65532 /out/data /data

VOLUME /data
EXPOSE 8080

# `kipu healthcheck` reads the listen address from the configuration and asks /healthz. It
# needs no shell, so it runs in this image.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["kipu", "healthcheck", "--config", "/etc/kipu/kipu.toml"]

ENTRYPOINT ["kipu", "serve", "--config", "/etc/kipu/kipu.toml"]
