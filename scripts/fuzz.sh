#!/usr/bin/env bash
# The differential fuzzer of validation, against a regtest node in Podman.
#
#   scripts/fuzz.sh CHAIN KIND CASES [SEED] [FROM]
#
# CHAIN is core (Bitcoin Core 32.1) or bchn (Bitcoin Cash Node 29.2.0).
# KIND is mempool (transactions through testmempoolaccept), intx (each
# transaction alone in a block, through getblocktemplate in proposal mode),
# block (whole blocks, in proposal mode), limits (blocks at the limits of
# size, weight, signature operations, BIP 30 and transactions of no input,
# in proposal mode; one block to a request), tokens (bchn: transactions of
# CashTokens at the edges of their rules, through testmempoolaccept) or all
# (every kind, one after the other). CASES is the number of cases of each kind, SEED the seed of the
# run (1 by default) and FROM the number of the first case (0 by default):
# a difference found in case 1234 of seed 7 runs again alone with
# `scripts/fuzz.sh core mempool 1 7 1234`.
#
# The progress, every difference and the counts go to the screen and to
# the file of HASKOIN_FUZZ_LOG if it is set. HASKOIN_FUZZ_BATCH (250) and
# HASKOIN_FUZZ_SHRINK (40) change the size of a batch and the rounds of
# shrinking. See doc/validation/fuzzing.md.
set -euo pipefail

if [ $# -lt 3 ]; then
  sed -n '2,22p' "$0"
  exit 2
fi

chain=$1
kind=$2
cases=$3
seed=${4:-1}
from=${5:-0}

case $chain in
  core) prefix="Bitcoin Core fuzzer" ;;
  bchn) prefix="Bitcoin Cash Node fuzzer" ;;
  *) echo "unknown chain: $chain" >&2; exit 2 ;;
esac

case $kind in
  mempool) match="$prefix, transactions in the mempool" ;;
  intx) match="$prefix, transactions in a block" ;;
  block) match="$prefix, blocks/" ;;
  limits) match="$prefix, blocks at the limits" ;;
  tokens) match="$prefix, tokens" ;;
  all) match="$prefix" ;;
  *) echo "unknown kind: $kind" >&2; exit 2 ;;
esac

cd "$(git rev-parse --show-toplevel)"
haskell-dev build
spec="$(stack path --dist-dir)/build/spec/spec"

export HASKOIN_FUZZ_CASES=$cases
export HASKOIN_FUZZ_SEED=$seed
export HASKOIN_FUZZ_FROM=$from
export HASKOIN_FUZZ_LOG=${HASKOIN_FUZZ_LOG:-/dev/stdout}
exec "$spec" --match "$match"
