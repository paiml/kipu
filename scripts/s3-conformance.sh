#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Run the S3 backend's conformance suite against a real SeaweedFS server in a throwaway container.
#
# The script starts docker.io/chrislusf/seaweedfs with random credentials and a free local port,
# creates a bucket with the AWS CLI, runs the ignored `s3_live` tests of kipu-storage, and removes
# its own container on exit, whatever happened. It touches no other container.
#
# Needs docker or podman (KIPU_CONTAINER_RUNTIME picks one), the AWS CLI, python3 and cargo.
#
#   scripts/s3-conformance.sh
set -euo pipefail

# Pinned, so a new server release cannot change what the suite tests against.
image="docker.io/chrislusf/seaweedfs@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef"
runtime="${KIPU_CONTAINER_RUNTIME:-}"
if [ -z "$runtime" ]; then
    if command -v docker >/dev/null 2>&1; then
        runtime="docker"
    elif command -v podman >/dev/null 2>&1; then
        runtime="podman"
    else
        echo "s3-conformance: needs docker or podman" >&2
        exit 2
    fi
fi
for tool in aws python3 cargo; do
    command -v "$tool" >/dev/null 2>&1 || { echo "s3-conformance: needs $tool" >&2; exit 2; }
done

random_hex() {
    od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'
}

suffix="$(random_hex 6)"
container="kipu-s3-conformance-${suffix}"
bucket="conformance-${suffix}"
access_key="KIPU$(random_hex 8)"
secret_key="$(random_hex 24)"
port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
endpoint="http://127.0.0.1:${port}"
config_dir="$(mktemp -d)"

cleanup() {
    # Remove only the container this run created, then its throwaway credentials.
    "$runtime" rm -f "$container" >/dev/null 2>&1 || true
    rm -rf "${config_dir:?}"
}
trap cleanup EXIT INT TERM

cat >"${config_dir}/s3.json" <<EOF
{"identities":[{"name":"kipu-conformance","credentials":[{"accessKey":"${access_key}","secretKey":"${secret_key}"}],"actions":["Admin","Read","Write","List","Tagging"]}]}
EOF

export AWS_ACCESS_KEY_ID="$access_key"
export AWS_SECRET_ACCESS_KEY="$secret_key"
export AWS_DEFAULT_REGION="us-east-1"
export AWS_REQUEST_CHECKSUM_CALCULATION="when_required"
export AWS_RESPONSE_CHECKSUM_VALIDATION="when_required"

echo "s3-conformance: starting ${image} as ${container} on ${endpoint}"
"$runtime" run -d --name "$container" \
    -p "127.0.0.1:${port}:8333" \
    -v "${config_dir}:/etc/seaweed:ro" \
    "$image" server -s3 -s3.port=8333 -s3.config=/etc/seaweed/s3.json -dir=/data >/dev/null

ready=0
for _ in $(seq 1 60); do
    if aws --endpoint-url "$endpoint" s3api list-buckets >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "s3-conformance: the server did not answer within 60 seconds" >&2
    "$runtime" logs "$container" 2>&1 | tail -n 40 >&2 || true
    exit 1
fi

aws --endpoint-url "$endpoint" s3api create-bucket --bucket "$bucket" >/dev/null
echo "s3-conformance: bucket ${bucket} created"

cd "$(dirname "$0")/.."
KIPU_TEST_S3_ENDPOINT="$endpoint" \
KIPU_TEST_S3_BUCKET="$bucket" \
KIPU_TEST_S3_ACCESS_KEY="$access_key" \
KIPU_TEST_S3_SECRET_KEY="$secret_key" \
    cargo test -p kipu-storage s3_live -- --ignored --nocapture
