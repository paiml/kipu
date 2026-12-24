#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Run every fuzz target for FUZZ_SECONDS (default 30), all at once, and fail on any crash, hang or
# failed assertion. Findings are left in fuzz/artifacts/<target>/.
#
# cargo-fuzz asks for a nightly compiler. RUSTC_BOOTSTRAP=1 lets the stable toolchain accept the
# same flags, so no rustup or nightly install is needed. Needs: cargo install cargo-fuzz.
#
#   scripts/fuzz.sh            # 30 seconds per target, the per-commit smoke run
#   FUZZ_SECONDS=3600 scripts/fuzz.sh   # the one-hour run
set -euo pipefail

cd "$(dirname "$0")/../fuzz"
export RUSTC_BOOTSTRAP=1
seconds="${FUZZ_SECONDS:-30}"
targets=(fuzz_manifest_decode fuzz_manifest_structured fuzz_paths_and_names fuzz_ids_and_digests fuzz_http_input fuzz_wire_bodies fuzz_card fuzz_apr)

cargo fuzz build >/dev/null

pids=()
for target in "${targets[@]}"; do
    cargo fuzz run "$target" -- -max_total_time="$seconds" -timeout=5 >"target/${target}.log" 2>&1 &
    pids+=("$!")
done

status=0
for index in "${!targets[@]}"; do
    target="${targets[$index]}"
    if wait "${pids[$index]}"; then
        runs="$(grep -oE 'Done [0-9]+ runs' "target/${target}.log" | tail -1)"
        echo "ok    ${target}: ${runs}"
    else
        echo "FAIL  ${target}: see fuzz/artifacts/${target}/ and fuzz/target/${target}.log"
        grep -E "panicked|ERROR|SUMMARY" "target/${target}.log" | head -5 | sed 's/^/        /' || true
        status=1
    fi
done
exit "$status"
