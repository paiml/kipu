#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Run `pmat enforce extreme` on every crate and fail unless each one ends in the Complete state.
#
# Why a script: `pmat enforce` exits 0 even when it reports violations, it cannot measure dead
# code at a workspace root (a workspace is not a compilation unit), and it reads coverage from an
# lcov.info file inside the path it analyzes. So the script writes one workspace lcov report,
# copies it next to each crate for the duration of the run, and judges each crate by the
# `State:` line pmat prints. A coverage or dead-code measurement that pmat could not take also
# fails the run, because "not measured" is not a clean result.
#
# Set LLVM_COV and LLVM_PROFDATA when llvm-tools-preview is not installed through rustup.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -z "${LLVM_COV:-}" ] && command -v llvm-cov >/dev/null 2>&1; then
    export LLVM_COV="$(command -v llvm-cov)"
    export LLVM_PROFDATA="$(command -v llvm-profdata)"
fi

crates=(crates/*/)
cleanup() {
    for dir in "${crates[@]}"; do
        rm -f "${dir}lcov.info"
    done
}
trap cleanup EXIT

echo "==> coverage report for pmat"
cargo llvm-cov --workspace --lcov --output-path lcov.info >/dev/null

status=0
for dir in "${crates[@]}"; do
    name="$(basename "$dir")"
    cp lcov.info "${dir}lcov.info"
    out="$(pmat enforce extreme --dry-run -p "$dir" 2>&1 || true)"
    rm -f "${dir}lcov.info"
    state="$(printf '%s\n' "$out" | grep -E '^State:' | tail -1 | sed 's/^State: *//')"
    violations="$(printf '%s\n' "$out" | grep -E '^Violations:' | tail -1 | sed 's/^Violations: *//')"
    if [ "$state" = "Complete" ] && ! printf '%s\n' "$out" | grep -q "not measured"; then
        echo "ok    ${name}"
    else
        echo "FAIL  ${name}: state=${state:-unknown} violations=${violations:-?}"
        # Everything after the analysis chatter: the state, the score and the violations themselves.
        printf '%s\n' "$out" | sed 's/\x1b\[[0-9;]*m//g' | grep -vE '^( *>>|Analyzing|⏰|📊|📝|📄|☠️|warning: --threshold)' | tail -n 40 | sed 's/^/        /' || true
        status=1
    fi
done

if [ "$status" -ne 0 ]; then
    echo "pmat enforce found violations. Run: pmat enforce extreme --dry-run -p crates/<name>"
fi
exit "$status"
