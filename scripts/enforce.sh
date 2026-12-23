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
    rm -f "${tests_log:-}"
    for dir in "${crates[@]}"; do
        rm -f "${dir}lcov.info"
    done
}
trap cleanup EXIT

echo "==> coverage report for pmat"
# Dependencies' sources are left out wherever CARGO_HOME is: cargo-llvm-cov only recognises the
# default ~/.cargo, and a CI job with its own cargo directory would otherwise count them.
# The test output is only shown when a test fails, from the first failure on.
tests_log="$(mktemp)"
if ! cargo llvm-cov --workspace --ignore-filename-regex '/(registry|git)/(src|checkouts)/' --lcov --output-path lcov.info >"$tests_log"; then
    sed -n '/^failures:/,$p' "$tests_log"
    exit 1
fi

status=0
for dir in "${crates[@]}"; do
    name="$(basename "$dir")"
    cp lcov.info "${dir}lcov.info"
    out="$(pmat enforce extreme --dry-run -p "$dir" 2>&1 || true)"
    state="$(printf '%s\n' "$out" | grep -E '^State:' | tail -1 | sed 's/^State: *//')"
    violations="$(printf '%s\n' "$out" | grep -E '^Violations:' | tail -1 | sed 's/^Violations: *//')"
    if [ "$state" = "Complete" ] && ! printf '%s\n' "$out" | grep -q "not measured"; then
        echo "ok    ${name}"
    else
        echo "FAIL  ${name}: state=${state:-unknown} violations=${violations:-?}"
        # pmat's summary does not name the failing check, so run it again with debug output.
        pmat enforce extreme --dry-run --debug -p "$dir" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -viE 'duplicate|dead code|>> ' | tail -n 60 | sed 's/^/        /' || true
        echo "        lcov.info: $(wc -c < "${dir}lcov.info") bytes, $(grep -c '^SF:' "${dir}lcov.info") files; first source: $(grep -m1 '^SF:' "${dir}lcov.info")"
        status=1
    fi
    rm -f "${dir}lcov.info"
done

if [ "$status" -ne 0 ]; then
    echo "pmat enforce found violations. Run: pmat enforce extreme --dry-run -p crates/<name>"
fi
exit "$status"
