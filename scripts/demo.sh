#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Start a throwaway Kipu instance with sample models, so the interface can be explored.
#
#   scripts/demo.sh              # serve on http://127.0.0.1:8080 until Ctrl-C
#   PORT=9000 scripts/demo.sh    # another port
#   DEMO_DIR=/tmp/kipu-demo scripts/demo.sh
#
# State lives in $DEMO_DIR (default ./.demo) and is deleted and rebuilt on every run. The
# administrator is "ada" with the password printed at the end. Needs curl; builds `kipu` first.
set -euo pipefail

cd "$(dirname "$0")/.."
port="${PORT:-8080}"
demo="${DEMO_DIR:-$PWD/.demo}"
base="http://127.0.0.1:${port}"
password="demo passphrase 123"

cargo build -q -p kipu
bin="$PWD/target/debug/kipu"

rm -rf "${demo:?}"
mkdir -p "$demo/seed"
cat >"$demo/kipu.toml" <<TOML
data_dir = "$demo/data"

[server]
listen = "127.0.0.1:${port}"
base_url = "${base}"

[database]
url = "sqlite://$demo/data/kipu.db"

[storage.default]
kind = "local"
root = "$demo/data"
TOML
printf '%s\n' "$password" >"$demo/password"
"$bin" admin bootstrap --config "$demo/kipu.toml" --handle ada --password-file "$demo/password" >/dev/null

"$bin" serve --config "$demo/kipu.toml" >"$demo/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT INT TERM
for _ in $(seq 1 50); do
    curl -fs "$base/healthz" >/dev/null 2>&1 && break
    sleep 0.2
done
curl -fs "$base/healthz" >/dev/null || { echo "server did not start; see $demo/server.log" >&2; exit 1; }

jar="$demo/cookies"
csrf() { awk '$6=="kipu_csrf"{v=$7} END{print v}' "$jar"; }

# Sign in as the administrator and mint an API token, the way a person would in the browser.
curl -fs -c "$jar" -b "$jar" "$base/login" >/dev/null
curl -fs -c "$jar" -b "$jar" -o /dev/null \
    --data-urlencode "handle=ada" --data-urlencode "password=$password" \
    --data-urlencode "csrf=$(csrf)" "$base/login"
curl -fs -c "$jar" -b "$jar" -o /dev/null "$base/settings/tokens"
token="$(curl -fs -c "$jar" -b "$jar" \
    --data-urlencode "name=demo" --data-urlencode "scope=models:write" \
    --data-urlencode "expires_days=30" --data-urlencode "csrf=$(csrf)" \
    "$base/settings/tokens" | grep -oE 'kipu_[0-9a-f]{64}' | head -1)"
[ -n "$token" ] || { echo "could not create a token" >&2; exit 1; }
export KIPU_ENDPOINT="$base" KIPU_TOKEN="$token"

seed() { # seed <name> <visibility>
    local dir="$demo/seed/$1"
    mkdir -p "$dir"
    [ -f "$dir/README.md" ] || printf '# %s\n\nA sample model for exploring Kipu.\n' "$1" >"$dir/README.md"
    printf '{"architecture": "demo", "layers": 4}\n' >"$dir/config.json"
    "$bin" model create "ada/$1" --visibility "$2" >/dev/null
}

mkdir -p "$demo/seed/tiny-classifier"
cat >"$demo/seed/tiny-classifier/README.md" <<'CARD'
---
license: apache-2.0
pipeline_tag: text-classification
library_name: aprender
language: [en]
tags: [demo, classifier, small]
base_model: [ada/team-notes]
datasets: [imdb]
model-index:
- name: tiny-classifier
  results:
  - task: {type: text-classification}
    dataset: {name: IMDB, type: imdb}
    metrics:
    - {type: accuracy, value: 0.91}
    - {type: f1, value: 0.89}
---

# tiny-classifier

A very small text classifier, used to show how a model card renders.

## Intended use

Sentiment labels for short English reviews. **Not** for anything that matters.

| Label | Meaning |
| --- | --- |
| `pos` | positive |
| `neg` | negative |

## How to use

```sh
kipu pull ada/tiny-classifier ./tiny-classifier
```

- [x] Weights published
- [ ] Evaluation on a second dataset

![architecture](docs/architecture.svg)

Unsafe HTML such as <script>alert("x")</script> is removed when the card is shown.[^1]

[^1]: Cards are converted from Markdown and sanitized on the server.
CARD
if command -v python3 >/dev/null; then
    python3 - "$demo/seed/tiny-classifier/model.safetensors" <<'PY'
import json, struct, sys
header = json.dumps({
    "embed.weight": {"dtype": "F32", "shape": [128, 64], "data_offsets": [0, 32768]},
    "head.bias": {"dtype": "BF16", "shape": [2], "data_offsets": [32768, 32772]},
}).encode()
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<Q", len(header)) + header + bytes(32772))
PY
fi
mkdir -p "$demo/seed/tiny-classifier/docs"
if command -v python3 >/dev/null; then
    python3 - "$demo/seed/tiny-classifier/docs/architecture.png" <<'PY'
import struct, sys, zlib
w, h = 480, 96
rows = b"".join(
    b"\x00" + bytes(c for x in range(w) for c in (79 + x * 60 // w, 70 + y, 229 - y))
    for y in range(h)
)
def chunk(kind, data):
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
png += chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")
open(sys.argv[1], "wb").write(png)
PY
fi
sed -i 's#docs/architecture.svg#docs/architecture.png#' "$demo/seed/tiny-classifier/README.md"
printf 'pickle bytes' >"$demo/seed/tiny-classifier/legacy.pkl"
seed tiny-classifier public
head -c 3000000 /dev/urandom >"$demo/seed/tiny-classifier/model.bin"
"$bin" push "$demo/seed/tiny-classifier" --to ada/tiny-classifier -m "Initial weights" >/dev/null
printf '{"architecture": "demo", "layers": 6}\n' >"$demo/seed/tiny-classifier/config.json"
"$bin" push "$demo/seed/tiny-classifier" --to ada/tiny-classifier -m "Deepen the network to six layers" >/dev/null

printf '{"architecture": "demo", "layers": 8}\n' >"$demo/seed/tiny-classifier/config.json"
"$bin" push "$demo/seed/tiny-classifier" --to ada/tiny-classifier --branch dev -m "Try eight layers on a branch" >/dev/null
printf '{"architecture": "demo", "layers": 6}\n' >"$demo/seed/tiny-classifier/config.json"

seed team-notes internal
"$bin" push "$demo/seed/team-notes" --to ada/team-notes -m "Start the notes" >/dev/null

seed private-experiment private
head -c 40000000 /dev/urandom >"$demo/seed/private-experiment/checkpoint.bin"
"$bin" push "$demo/seed/private-experiment" --to ada/private-experiment -m "First checkpoint (two parts)" >/dev/null

seed empty-model public

cat <<MSG

Kipu is running at ${base}
  sign in as  ada
  password    ${password}
  API token   ${token}
  models      ada/tiny-classifier (public, 2 commits), ada/team-notes (internal),
              ada/private-experiment (private, 40 MB in two parts), ada/empty-model (empty)
  server log  ${demo}/server.log

Try:  KIPU_ENDPOINT=${base} KIPU_TOKEN=${token} target/debug/kipu pull ada/tiny-classifier ./pulled
Press Ctrl-C to stop the server.
MSG
wait "$server"
