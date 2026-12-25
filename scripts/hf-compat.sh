#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Client test for the read-only Hugging Face routes of Kipu.
#
# The script starts a throwaway server on a free loopback port, pushes a few models with `kipu`,
# and runs scripts/hf_compat_test.py under uv once for each huggingface_hub version listed below.
# Every client talks to the loopback server only: HF_ENDPOINT is always set, telemetry and XET are
# off, and HF_HOME is a temporary folder. The server and the folder are removed on exit.
#
#   scripts/hf-compat.sh
#
# Needs cargo, uv, python3 and curl. It builds `kipu` first.
set -euo pipefail

cd "$(dirname "$0")/.."
root="$PWD"
bin="$root/target/debug/kipu"
work="$(mktemp -d)"
server=""

cleanup() {
    # Stop only the server this run started, then remove its folder.
    local status=$?
    if [ -n "$server" ]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
    fi
    if [ "$status" -ne 0 ] && [ -f "$work/server.log" ]; then
        echo "hf-compat: last lines of the server log:" >&2
        tail -n 40 "$work/server.log" >&2 || true
    fi
    rm -rf "${work:?}"
}
trap cleanup EXIT INT TERM

for tool in cargo uv python3 curl; do
    command -v "$tool" >/dev/null 2>&1 || { echo "hf-compat: needs $tool" >&2; exit 2; }
done

cargo build -q -p kipu

port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
base="http://127.0.0.1:${port}"
password="hf compat passphrase 123"
printf '%s\n' "$password" >"$work/password"
cat >"$work/kipu.toml" <<TOML
data_dir = "$work/data"

[server]
listen = "127.0.0.1:${port}"
base_url = "${base}"

[database]
url = "sqlite://$work/data/kipu.db"

[storage.default]
kind = "local"
root = "$work/data"
TOML
"$bin" admin bootstrap --config "$work/kipu.toml" --handle ada --password-file "$work/password" >/dev/null

write_token="$("$bin" admin token --config "$work/kipu.toml" --handle ada --name hf-compat-write \
    --scope models:write --scope models:read --days 1 | grep -oE 'kipu_[0-9a-f]{64}' | head -1)"
read_token="$("$bin" admin token --config "$work/kipu.toml" --handle ada --name hf-compat-read \
    --scope models:read --days 1 | grep -oE 'kipu_[0-9a-f]{64}' | head -1)"
[ -n "$write_token" ] && [ -n "$read_token" ] || { echo "hf-compat: could not create the tokens" >&2; exit 1; }

"$bin" serve --config "$work/kipu.toml" >"$work/server.log" 2>&1 &
server=$!
for _ in $(seq 1 50); do
    curl -fs "$base/healthz" >/dev/null 2>&1 && break
    sleep 0.2
done
curl -fs "$base/healthz" >/dev/null || { echo "hf-compat: the server did not start" >&2; exit 1; }

export KIPU_ENDPOINT="$base" KIPU_TOKEN="$write_token"

# Fixtures: two revisions of one model with a folder, a card and a file over 10 MB.
fixtures="$work/fixtures"
rev1="$fixtures/rev1"
rev2="$fixtures/rev2"
mkdir -p "$rev1/docs"
cat >"$rev1/README.md" <<'CARD'
---
license: apache-2.0
pipeline_tag: text-classification
library_name: aprender
language: [en]
tags: [demo, classifier, small]
---

# hf-tiny

A small model used to check the Hugging Face compatibility routes.
CARD
printf '{"architecture": "demo", "layers": 4, "rev": 1}\n' >"$rev1/config.json"
printf 'notes for the first revision\n' >"$rev1/docs/notes.txt"
head -c 12582912 /dev/urandom >"$rev1/big.bin"
cp -r "$rev1" "$rev2"
printf '{"architecture": "demo", "layers": 4, "rev": 2}\n' >"$rev2/config.json"
printf 'notes for the second revision\n' >"$rev2/docs/notes.txt"

small="$fixtures/small"
mkdir -p "$small"
printf '# small\n\nA model with one file.\n' >"$small/README.md"
printf '{"architecture": "demo", "layers": 1}\n' >"$small/config.json"

# ada/hf-tiny: two revisions on main, a tag on the first, and a branch that holds the second.
"$bin" model create ada/hf-tiny --visibility public >/dev/null
"$bin" push --to ada/hf-tiny -m "First revision" "$rev1" >/dev/null
"$bin" tag create ada/hf-tiny v1 >/dev/null
"$bin" push --to ada/hf-tiny -m "Second revision" "$rev2" >/dev/null
"$bin" push --to ada/hf-tiny --branch dev -m "Dev branch" "$rev2" >/dev/null

# ada/hf-private, ada/hf-view (view-only) and 31 public models for the paging check.
"$bin" model create ada/hf-private --visibility private >/dev/null
"$bin" push --to ada/hf-private -m "Private model" "$small" >/dev/null
"$bin" model create ada/hf-view --visibility view-only >/dev/null
"$bin" push --to ada/hf-view -m "View-only model" "$rev2" >/dev/null
# ada/hf-tokenizer: a config and a fast tokenizer, read by transformers without torch.
tokenizer="$fixtures/tokenizer"
mkdir -p "$tokenizer"
printf '{"model_type": "bert", "vocab_size": 3}\n' >"$tokenizer/config.json"
cat >"$tokenizer/tokenizer.json" <<'JSON'
{"version": "1.0", "truncation": null, "padding": null, "added_tokens": [],
 "normalizer": null, "pre_tokenizer": {"type": "Whitespace"}, "post_processor": null,
 "decoder": null, "model": {"type": "WordLevel",
 "vocab": {"[UNK]": 0, "hello": 1, "world": 2}, "unk_token": "[UNK]"}}
JSON
printf '{"tokenizer_class": "PreTrainedTokenizerFast", "unk_token": "[UNK]"}\n' \
    >"$tokenizer/tokenizer_config.json"
"$bin" model create ada/hf-tokenizer --visibility public >/dev/null
"$bin" push --to ada/hf-tokenizer -m "Tokenizer" "$tokenizer" >/dev/null

for n in $(seq -w 1 31); do
    "$bin" model create "ada/hf-bulk-$n" --visibility public >/dev/null
    "$bin" push --to "ada/hf-bulk-$n" -m "Bulk model $n" "$small" >/dev/null
done

export KIPU_TOKEN="$read_token"
export HFC_SERVER="$base" HFC_READ_TOKEN="$read_token" HFC_WRITE_TOKEN="$write_token"
export HFC_FIXTURES="$fixtures" HFC_WORK="$work"
export HF_HUB_DISABLE_TELEMETRY=1 HF_HUB_DISABLE_XET=1

# The newest 1.x release, then the last 0.x release that still ships huggingface-cli. Every
# version runs even when an earlier one fails; the script exits 1 if any did.
status=0
for spec in 'huggingface_hub>=1,<2' 'huggingface_hub==0.34.4'; do
    echo "hf-compat: client $spec"
    HF_ENDPOINT="$base/hf" HF_HOME="$work/hf-home-${spec//[^0-9a-z]/_}" \
        uv run --quiet --with "$spec" python "$root/scripts/hf_compat_test.py" || status=1
done
exit "$status"
