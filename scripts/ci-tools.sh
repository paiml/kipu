#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Tool checks for CI jobs on self-hosted runners. Such a runner carries only what was installed on
# it, so a job says what it needs up front and fails by name instead of dying halfway through.
#
#   scripts/ci-tools.sh need CMD...              fail, naming every command that is missing
#   scripts/ci-tools.sh any CMD...               print the path of the first command found, or fail
#   scripts/ci-tools.sh ensure CMD CRATE VERSION make one pinned version of a cargo tool available
#
# `ensure` installs into a per-version directory under $KIPU_CI_TOOLS (default
# ~/.cache/kipu-ci/tools) and adds its bin directory to $GITHUB_PATH, so a later step sees it. A
# version that is already installed is reused, which keeps a runner's own copy from drifting the
# result. Pinned versions are the ones `make gate` was last run with.
set -euo pipefail

usage() {
    sed -n '4,10p' "$0" >&2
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
        mv -T "$staging" "$root" 2>/dev/null || rm -rf "$staging"
    fi
    echo "$root/bin" >> "${GITHUB_PATH:-/dev/null}"
    echo "$cmd $version: $root/bin/$cmd"
}

[ $# -ge 1 ] || usage
action=$1
shift
case "$action" in
    need) [ $# -ge 1 ] || usage; need "$@" ;;
    any) [ $# -ge 1 ] || usage; any "$@" ;;
    ensure) [ $# -eq 3 ] || usage; ensure "$@" ;;
    *) usage ;;
esac
