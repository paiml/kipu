#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Tool checks for CI jobs on self-hosted runners. Such a runner carries only what was installed on
# it, so a job says what it needs up front and fails by name instead of dying halfway through.
#
#   scripts/ci-tools.sh need CMD...              fail, naming every command that is missing
#   scripts/ci-tools.sh any CMD...               print the path of the first command found, or fail
#   scripts/ci-tools.sh ensure CMD CRATE VERSION make one pinned version of a cargo tool available
#   scripts/ci-tools.sh fetch CMD VERSION URL SHA256
#                                                make one pinned prebuilt tool available
#   scripts/ci-tools.sh pinned TOOL...           fetch the prebuilt release this repository pins
#                                                (pmat, cargo-llvm-cov)
#   scripts/ci-tools.sh cancel-run               cancel this workflow run (fail fast)
#   scripts/ci-tools.sh memory-tmp CMD...        run a command with its temporary files in memory
#
# `ensure` installs into a per-version directory under $KIPU_CI_TOOLS (default
# ~/.cache/kipu-ci/tools) and adds its bin directory to $GITHUB_PATH, so a later step sees it. A
# version that is already installed is reused, which keeps a runner's own copy from drifting the
# result. Pinned versions are the ones `make gate` was last run with.
#
# `fetch` is `ensure` without the compile, for tools that are slow to build and small runners cannot
# afford it: it downloads a .tar.gz release, refuses to go on unless the archive matches the SHA-256
# given with it, and installs the file named CMD found anywhere inside it. `pinned` holds those
# versions and checksums in one place. To move one, take the checksum from the release's published
# .sha256 file and run `make enforce` with the new tool.
set -euo pipefail

usage() {
    sed -n '4,17p' "$0" >&2
    exit 2
}

need() {
    local missing=() cmd
    for cmd in "$@"; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    if [ "${#missing[@]}" -gt 0 ]; then
        echo "::error::this runner is missing: ${missing[*]}" >&2
        return 1
    fi
}

any() {
    local cmd
    for cmd in "$@"; do
        if command -v "$cmd" >/dev/null 2>&1; then
            command -v "$cmd"
            return 0
        fi
    done
    echo "::error::this runner has none of: $*" >&2
    return 1
}

ensure() {
    local cmd=$1 crate=$2 version=$3
    local root="${KIPU_CI_TOOLS:-$HOME/.cache/kipu-ci/tools}/$crate-$version"
    if [ ! -x "$root/bin/$cmd" ]; then
        need cargo
        local staging="$root.$$"
        cargo install --locked --root "$staging" --version "$version" "$crate"
        # Two jobs on one runner may install the same version at once: the first to finish wins.
        mv -T "$staging" "$root" 2>/dev/null || rm -rf "${staging:?}"
    fi
    echo "$root/bin" >> "${GITHUB_PATH:-/dev/null}"
    echo "$cmd $version: $root/bin/$cmd"
}

fetch() {
    local cmd=$1 version=$2 url=$3 sha=$4
    local root="${KIPU_CI_TOOLS:-$HOME/.cache/kipu-ci/tools}/$cmd-$version"
    if [ ! -x "$root/bin/$cmd" ]; then
        need curl tar sha256sum find
        local staging="$root.$$"
        local archive="$staging.tar.gz"
        mkdir -p "$(dirname "$root")"
        curl --fail --silent --show-error --location --retry 3 --output "$archive" "$url"
        local actual
        actual="$(sha256sum "$archive" | cut -d' ' -f1)"
        if [ "$actual" != "$sha" ]; then
            echo "::error::$url has sha256 $actual, expected $sha" >&2
            rm -f "$archive"
            return 1
        fi
        mkdir -p "$staging.x" "$staging/bin"
        tar -xzf "$archive" -C "$staging.x"
        local found
        found="$(find "$staging.x" -type f -name "$cmd" | head -n 1)"
        if [ -z "$found" ]; then
            echo "::error::no file named $cmd in $url" >&2
            rm -rf "${archive:?}" "${staging:?}" "${staging:?}.x"
            return 1
        fi
        install -m 0755 "$found" "$staging/bin/$cmd"
        # Two jobs on one runner may fetch the same version at once: the first to finish wins.
        mv -T "$staging" "$root" 2>/dev/null || true
        rm -rf "${archive:?}" "${staging:?}" "${staging:?}.x"
    fi
    echo "$root/bin" >> "${GITHUB_PATH:-/dev/null}"
    echo "$cmd $version: $root/bin/$cmd"
}

# One failed job is enough to know the run cannot pass, so the others are stopped instead of
# keeping runners busy for an hour. Needs the `actions: write` permission.
cancel_run() {
    need curl
    curl --fail --silent --show-error --max-time 20 --request POST \
        --header "Authorization: Bearer ${GITHUB_TOKEN:?GITHUB_TOKEN is not set}" \
        --header "Accept: application/vnd.github+json" \
        "${GITHUB_API_URL:-https://api.github.com}/repos/${GITHUB_REPOSITORY:?}/actions/runs/${GITHUB_RUN_ID:?}/cancel"
    echo "cancelled run $GITHUB_RUN_ID"
}

# The tests write many small databases and blobs, and every write is synced to disk. On a runner
# with a slow or busy disk that takes most of the time, and the files are thrown away anyway. The
# whole suite needs about 250 MB. A container often has only 64 MB in /dev/shm: with less than 2 GB
# free there, the command runs with the usual temporary directory.
memory_tmp() {
    local shm="${KIPU_CI_SHM:-/dev/shm}" dir free
    free="$(df --output=avail -k "$shm" 2>/dev/null | tail -n 1)" || free=0
    if [ "${free:-0}" -lt 2097152 ] || ! dir="$(mktemp -d "$shm/kipu-ci.XXXXXX" 2>/dev/null)"; then
        echo "temporary files: usual directory, too little room in $shm"
        "$@"
        return
    fi
    echo "temporary files: $dir"
    trap "rm -rf '$dir'" EXIT
    TMPDIR="$dir" "$@"
}

pinned() {
    local tool
    for tool in "$@"; do
        case "$tool" in
            pmat)
                fetch pmat 3.48.3 \
                    "https://github.com/paiml/paiml-mcp-agent-toolkit/releases/download/v3.48.3/pmat-v3.48.3-x86_64-unknown-linux-musl.tar.gz" \
                    0b5beb7fae40e5f14b320a5fbed33432155ed120adab7db0e00d374b8314509f ;;
            cargo-llvm-cov)
                fetch cargo-llvm-cov 0.6.23 \
                    "https://github.com/taiki-e/cargo-llvm-cov/releases/download/v0.6.23/cargo-llvm-cov-x86_64-unknown-linux-gnu.tar.gz" \
                    5e636720e36da2b6f4a9b44cd394c269411f224461244ea55976deba5169245c ;;
            *) echo "::error::no pinned release for $tool" >&2; return 1 ;;
        esac
    done
}

[ $# -ge 1 ] || usage
action=$1
shift
case "$action" in
    need) [ $# -ge 1 ] || usage; need "$@" ;;
    any) [ $# -ge 1 ] || usage; any "$@" ;;
    ensure) [ $# -eq 3 ] || usage; ensure "$@" ;;
    fetch) [ $# -eq 4 ] || usage; fetch "$@" ;;
    cancel-run) [ $# -eq 0 ] || usage; cancel_run ;;
    memory-tmp) [ $# -ge 1 ] || usage; memory_tmp "$@" ;;
    pinned) [ $# -ge 1 ] || usage; pinned "$@" ;;
    *) usage ;;
esac
