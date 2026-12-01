#!/usr/bin/env bash
# Shows the memory of the map of the chain of Haskoin.Validation.NodeFiles.ChainMap
# on a made-up chain of N blocks (1,000,000 by default): builds
# scripts/ChainMapMemory.hs against the release build of the library, runs
# it with a heap of at most 512 MB, and prints the live bytes for each block
# and the runtime's statistics ("maximum residency").
#
#   scripts/chainmap-memory.sh [BLOCKS]
#
# Needs the release build first:
#   stack build --work-dir .stack-work-bench
set -euo pipefail

blocks="${1:-1000000}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

stack --work-dir .stack-work-bench exec -- \
  ghc -O1 -rtsopts -outputdir "$work" -o "$work/chainmap-memory" "$here/ChainMapMemory.hs" >/dev/null

"$work/chainmap-memory" "$blocks" +RTS -M512m -s -RTS
