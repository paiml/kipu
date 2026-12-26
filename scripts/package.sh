#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the release binary in the builder image that the Dockerfile pins, then write the release
# archive for this machine's architecture to dist/, with SHA256SUMS beside it. Nothing is
# published.
#
#   scripts/package.sh
#
# The archive is kipu-VERSION-linux-ARCH.tar.gz. It holds one directory with the binary, the
# systemd unit, the example configuration, LICENSE and NOTICE. SOURCE_DATE_EPOCH, when set, fixes
# the timestamps in the archive; otherwise the time of the last commit is used.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

require() {
	command -v "$1" >/dev/null 2>&1 || {
		echo "package: $1 is needed" >&2
		exit 1
	}
}

require docker
require sha256sum
require tar

for file in NOTICE LICENSE deploy/kipu.service deploy/kipu.example.toml; do
	[ -f "$file" ] || {
		echo "package: $file is missing" >&2
		exit 1
	}
done

# The builder is the image on the FROM line that is named builder, so the pin lives in one place.
builder="$(awk '$1 == "FROM" && $NF == "builder" { print $2; exit }' Dockerfile)"
toolchain="$(awk -F'"' '/^channel = / { print $2; exit }' rust-toolchain.toml)"
version="$(awk '/^\[workspace.package\]/ { in_pkg = 1; next } /^\[/ { in_pkg = 0 }
	in_pkg && /^version = / { gsub(/"/, "", $3); print $3; exit }' Cargo.toml)"
arch="$(uname -m)"
name="kipu-${version}-linux-${arch}"
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"

# The name becomes a path, and part of it is read from Cargo.toml.
if [[ "$name" == */* || "$name" == *..* ]]; then
	echo "the version in Cargo.toml cannot be used in a file name" >&2
	exit 1
fi

if [ -z "$builder" ] || [ -z "$toolchain" ] || [ -z "$version" ]; then
	echo "package: cannot read the builder, the toolchain or the version" >&2
	exit 1
fi

# The build runs as root in the container, so its output is handed back to the invoking user.
# CARGO_HOME moves into target/ so the registry is kept between runs and stays out of the image.
docker run --rm \
	-v "$root:/src" -w /src \
	-e CARGO_HOME=/src/target/package-cargo \
	-e RUSTUP_TOOLCHAIN="$toolchain" \
	-e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
	"$builder" bash -c '
		set -euo pipefail
		cargo build --release --locked -p kipu --target-dir /src/target/package
		chown -R "${HOST_UID:?}:${HOST_GID:?}" /src/target/package /src/target/package-cargo
	'

stage="dist/$name"
rm -rf "${stage:?}"
mkdir -p "$stage"
install -m 0755 target/package/release/kipu "$stage/kipu"
install -m 0644 deploy/kipu.service deploy/kipu.example.toml LICENSE NOTICE "$stage/"

touch --date="@$epoch" "$stage" "$stage"/*
tar --sort=name --owner=0 --group=0 --numeric-owner \
	-C dist -czf "dist/$name.tar.gz" "$name"
rm -rf "${stage:?}"

(cd dist && sha256sum "$name.tar.gz" > SHA256SUMS)
echo "wrote dist/$name.tar.gz"
echo "wrote dist/SHA256SUMS"
