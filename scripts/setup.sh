#!/usr/bin/env bash
# Gets what the proof is checked with, into deps/: Rattle at one fixed commit, and AnTT, its proof assistant, built from
# that commit. Nothing outside this folder is changed, apart from what cargo and rustup keep for themselves.
#
# usage: scripts/setup.sh
set -euo pipefail
cd "$(dirname "$0")/.."

COMMIT=3237c1496bb7566637d2bacf51c67d8c984d4e56
URL=https://github.com/anthropics/rattle.git

fail() { echo "setup: $*" >&2; exit 1; }

# macOS has older tools under these names. Homebrew keeps the GNU ones apart.
if [ "$(uname)" = Darwin ]; then
  command -v brew > /dev/null || fail "needs Homebrew, for the GNU tools (https://brew.sh)"
  # macOS comes with bash 3.2.
  newer=$(brew --prefix)/bin/bash
  if ((BASH_VERSINFO[0] < 4)) && [ -x "$newer" ]; then exec "$newer" scripts/setup.sh "$@"; fi
  for tool in coreutils findutils gnu-sed grep gawk; do
    folder=$(brew --prefix)/opt/$tool/libexec/gnubin
    [ -d "$folder" ] && PATH="$folder:$PATH"
  done
  export PATH
fi
((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 404)) || fail "needs bash 4.4 or later (this is $BASH_VERSION, see the README)"
for tool in git cargo rustup python3 cc; do command -v "$tool" > /dev/null || fail "needs $tool (see the README)"; done
for tool in realpath sed grep find sha256sum awk; do
  version=$("$tool" --version 2> /dev/null < /dev/null | head -1 || true)
  [[ $version = *GNU* && $version != *BSD* ]] || fail "needs the GNU $tool (see the README)"
done

echo "Rattle at ${COMMIT:0:12}"
if [ ! -d deps/rattle/.git ]; then
  git init -q deps/rattle
  git -C deps/rattle remote add origin "$URL"
fi
if [ "$(git -C deps/rattle rev-parse -q --verify HEAD || true)" != "$COMMIT" ]; then
  git -C deps/rattle fetch -q --depth 1 origin "$COMMIT"
  git -C deps/rattle checkout -q --detach "$COMMIT"
fi

# Rattle builds AnTT as one unit, for speed. That takes more than 8 GB of memory, so this doesn't.
echo "AnTT, from source"
(cd deps/rattle/antt &&
  CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo build --release --locked --bin antt)

# Rattle has a script that lays out its processor model for AnTT. It takes a list of modules. The proof needs two more.
echo "Rattle's processor model"
modules=deps/rattle/rattle/bootstrap/mounts/modules
for module in x64.Level x64_performs.Lemmas.Attempts.Encoded; do
  grep -qx "$module" "$modules" || echo "$module" >> "$modules"
done
(cd deps/rattle/rattle && bash bootstrap/mounts/generate.sh)

echo "Ready. Next: scripts/verify.py"
