#!/usr/bin/env bash
# Shows that the snapshot reader and writer of Haskoin.Validation.Snapshot
# run in constant memory: builds scripts/SnapshotMemory.hs against the
# release build of the library, writes and reads a snapshot of N coins
# (3,000,000 by default) with a heap of at most 64 MB, and prints the
# runtime's statistics, whose "maximum residency" must stay a few MB.
#
#   scripts/snapshot-memory.sh [COINS] [muhash]
#
# Needs the release build first:
#   stack build --work-dir .stack-work-bench
set -euo pipefail

coins="${1:-3000000}"
hashing="${2:-}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

stack --work-dir .stack-work-bench exec -- \
  ghc -O1 -rtsopts -outputdir "$work" -o "$work/snapshot-memory" "$here/SnapshotMemory.hs" >/dev/null

"$work/snapshot-memory" "$coins" "$work/snapshot.dat" $hashing +RTS -M64m -s -RTS
