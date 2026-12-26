#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Run the tests that need PostgreSQL against a real server in a throwaway container.
#
# The script starts docker.io/library/postgres with a random password on a free local port, runs
# the ignored `live_tests` of kipu-meta and the ignored `postgres_tests` of kipu-api (the whole
# server router on PostgreSQL), and removes its own container on exit, whatever happened.
# It touches no other container. The kipu-api tests each use a database named kipu_api_<scenario>;
# the script creates those databases before the tests run.
#
# Needs docker or podman (KIPU_CONTAINER_RUNTIME picks one), python3 and cargo.
#
#   scripts/postgres-conformance.sh
set -euo pipefail

# Pinned, so a new server release cannot change what the suite tests against.
image="docker.io/library/postgres@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71"
runtime="${KIPU_CONTAINER_RUNTIME:-}"
if [ -z "$runtime" ]; then
    runtime="$(command -v docker || command -v podman || true)"
fi
[ -n "$runtime" ] || { echo "postgres-conformance: needs docker or podman" >&2; exit 2; }
for tool in python3 cargo; do
    command -v "$tool" >/dev/null 2>&1 || { echo "postgres-conformance: needs $tool" >&2; exit 2; }
done

suffix="$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
password="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
container="kipu-postgres-conformance-${suffix}"
port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"

cleanup() {
    # Remove only the container this run created.
    "$runtime" rm -f "$container" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

echo "postgres-conformance: starting ${container} on port ${port}"
POSTGRES_PASSWORD="$password" "$runtime" run -d --name "$container" \
    -p "127.0.0.1:${port}:5432" -e POSTGRES_PASSWORD "$image" >/dev/null

ready=0
for _ in $(seq 1 60); do
    # Over TCP: the server that initializes the database listens on its socket only.
    if "$runtime" exec "$container" pg_isready -q -h 127.0.0.1 -U postgres; then
        ready=1
        break
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "postgres-conformance: the server did not answer within 60 seconds" >&2
    "$runtime" logs "$container" 2>&1 | tail -n 40 >&2 || true
    exit 1
fi

# One database per kipu-api scenario. Keep this list in step with postgres_tests.rs.
scenarios="setup push_pull orgs access gc move audit concurrent second"
for scenario in $scenarios; do
    "$runtime" exec "$container" psql -U postgres -v ON_ERROR_STOP=1 -q \
        -c "CREATE DATABASE kipu_api_${scenario}" >/dev/null
done

cd "$(dirname "$0")/.."
export KIPU_TEST_POSTGRES_URL="postgres://postgres:${password}@127.0.0.1:${port}"
cargo test -p kipu-meta live_tests -- --ignored
# Four at a time keeps the connections of the parallel tests inside the server's limit.
cargo test -p kipu-api postgres_tests -- --ignored --test-threads=4
