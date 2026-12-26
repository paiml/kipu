.SUFFIXES:
.DELETE_ON_ERROR:
.PHONY: comply wasm browser-test build test fmt fmt-check lint complexity satd gate cov deny tdg dead-code enforce fuzz hooks package clean

build:
	cargo build --workspace --all-targets

test:
	cargo test --workspace

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

# Warnings are errors; the clippy thresholds live in clippy.toml.
lint:
	cargo clippy --workspace --all-targets -- -D warnings

# Cyclomatic <= 10 comes from `pmat quality-gates` reading .pmat-gates.toml.
# Cognitive <= 15 comes from the singular `pmat quality-gate` reading pmat.toml, which
# ignores the cyclomatic key and would otherwise allow 30. Both must pass.
complexity:
	pmat quality-gates
	pmat quality-gate --checks complexity

# Self-admitted technical debt is zero tolerance.
satd:
	@! grep -rnE "TODO|FIXME|XXX|HACK" crates --include='*.rs' || \
		(echo "SATD comments found" && exit 1)

# Everything CI runs, in fail-fast order.
gate: fmt-check lint satd complexity comply test enforce

# The project-wide checks of pmat. Its limits are in .pmat-gates.toml, and
# the checks that are turned off are in .pmat.yaml, each with the reason. pmat grades functions
# from an index that it does not refresh by itself, so the index is rebuilt first.
comply:
	@pmat query main --rebuild-index --limit 1 > /dev/null
	pmat comply check --failures-only

# The floor is the last measured value, rounded down (96.4% on 2026-12-15). It only goes up.
# Set LLVM_COV and LLVM_PROFDATA if llvm-tools-preview is not installed through rustup.
cov:
	cargo llvm-cov --workspace --ignore-filename-regex '/(registry|git)/(src|checkouts)/' --fail-under-lines 95

# Technical-debt grade; fails below 90.
tdg:
	@score=$$(pmat tdg . 2>&1 | grep -oE "Overall Score: [0-9.]+" | grep -oE "[0-9.]+$$"); \
		echo "TDG score: $$score"; \
		awk -v s="$$score" 'BEGIN { exit (s + 0 >= 90 ? 0 : 1) }' || (echo "TDG below 90" && exit 1)

# pmat measures dead code per crate: a workspace root is not a compilation unit.
dead-code:
	@for c in crates/*; do pmat analyze dead-code --path $$c || exit 1; done

# pmat enforce extreme, per crate, failing on any state other than Complete. It exits 0 on its
# own even with violations, so scripts/enforce.sh reads its verdict. It covers per-file TDG,
# duplication, coverage and dead code.
enforce:
	scripts/enforce.sh

# Coverage-guided fuzzing of the parsers and validators (cargo install cargo-fuzz). A short run by
# default; FUZZ_SECONDS=3600 make fuzz is the one-hour run. Works on stable through
# RUSTC_BOOTSTRAP, set in the script.
fuzz:
	scripts/fuzz.sh

# Rebuild the uploader's WebAssembly module (needs the wasm32 target; see scripts/build-wasm.sh).
wasm:
	scripts/build-wasm.sh

# Drive a real headless Chromium through the browser uploader against a running instance:
#   make browser-test ENDPOINT=http://127.0.0.1:8080 HANDLE=ada PASSWORD=...
# Run it in a container or CI image, not on a workstation.
browser-test:
	scripts/browser_upload_test.py --endpoint "$(ENDPOINT)" --handle "$(HANDLE)" --password "$(PASSWORD)"

# Release archive in dist/: the binary built in the pinned builder image, the systemd unit, the
# example configuration, LICENSE, NOTICE and SHA256SUMS. Publishes nothing.
package:
	scripts/package.sh

# Pre-commit hooks. Needs a git repository: run `git init` first.
hooks:
	pmat hooks install

deny:
	cargo deny check

clean:
	cargo clean
