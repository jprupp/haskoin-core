#!/usr/bin/env bash
#
# Test of scripts/utxo-commitments.sh without a node: a stand-in for
# bitcoin-cli answers from the answers of two regtest nodes recorded in
# data/utxo-commitments/ (Bitcoin Core 32.1 and Bitcoin Cash Node 29.2.0,
# 220 blocks each, with -coinstatsindex=1), and the output must be the one
# recorded next to them. Then each check of the script must stop it, with
# nothing on standard output.
#
# Usage: scripts/utxo-commitments-test.sh   (from the root of the repository)
#
# The script calls itself as the stand-in: scripts/utxo-commitments-test.sh
# --answer DIR METHOD [ARG...] prints DIR/METHOD_ARG....txt, or fails as the
# node does for a call it does not know. A block hash in the name is cut to
# its first 16 digits, which keep the names apart and the file list of
# haskoin-core.cabal within 120 columns.

set -euo pipefail

if [ "${1:-}" = "--answer" ]; then
  dir="$2"
  shift 2
  name="$(echo "$*" | tr ' ' '_' | sed -E 's/([0-9a-f]{16})[0-9a-f]{48}/\1/g')"
  file="$dir/$name.txt"
  if [ -f "$file" ]; then
    cat "$file"
    exit 0
  fi
  echo "error: no recorded answer for $*" >&2
  exit 1
fi

script=scripts/utxo-commitments.sh
data=data/utxo-commitments
self="$0"
failures=0
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The recorded answer of gettxoutsetinfo is named after the block hash of a
# height, as the script asks by hash, cut to its first 16 digits.
at() { tr -d ' \n"' <"$work/copy/getblockhash_$1.txt" | cut -c1-16; }

pass() { echo "ok: $1"; }
fail() {
  echo "FAILED: $1" >&2
  failures=$((failures + 1))
}

# expect_output NAME EXPECTED_FILE DIR NETWORK: the run succeeds and prints
# the expected file. The environment of the caller sets the options.
expect_output() {
  local name=$1 expected=$2 dir=$3 network=$4
  if "$script" "$network" "$self" --answer "$dir" >"$work/out" 2>"$work/err" && cmp -s "$work/out" "$expected"; then
    pass "$name"
  else
    fail "$name"
    diff "$expected" "$work/out" >&2 || true
    cat "$work/err" >&2
  fi
}

# expect_refusal NAME PATTERN DIR NETWORK: the run fails, prints nothing,
# and its message matches the pattern.
expect_refusal() {
  local name=$1 pattern=$2 dir=$3 network=$4
  if "$script" "$network" "$self" --answer "$dir" >"$work/out" 2>"$work/err"; then
    fail "$name: it did not fail"
  elif [ -s "$work/out" ]; then
    fail "$name: it printed something"
  elif ! grep -q -- "$pattern" "$work/err"; then
    fail "$name: the message is not about $pattern"
    cat "$work/err" >&2
  else
    pass "$name"
  fi
}

hash120="$(cat "$data/btcreg/getblockhash_120.txt")"

# The output, on each chain. Height 0 of Bitcoin Core is the empty set,
# whose value Haskoin.Validation.UtxoHashSpec checks too.
INTERVAL=50 MARGIN=10 SNAPSHOTS="120:$hash120" \
  expect_output "Bitcoin Core: genesis, every 50 blocks and a snapshot" "$data/btcreg.expected" "$data/btcreg" btcreg
INTERVAL=50 MARGIN=10 ANCHOR=60 \
  expect_output "Bitcoin Cash Node: the parent of the anchor and every 50 blocks" \
  "$data/bchreg.expected" "$data/bchreg" bchreg

# A snapshot too close to the tip is left out, and said so.
INTERVAL=50 MARGIN=10 SNAPSHOTS="215:$hash120" "$script" btcreg "$self" --answer "$data/btcreg" \
  >"$work/out" 2>"$work/err" || true
if grep -q "215 is not 10 blocks below" "$work/err" && ! grep -q "( 215," "$work/out"; then
  pass "a snapshot too close to the tip is left out"
else
  fail "a snapshot too close to the tip is left out"
fi

# The checks.
INTERVAL=50 MARGIN=10 expect_refusal "another network" "not main" "$data/btcreg" btc
INTERVAL=50 MARGIN=10 expect_refusal "the hash of the other chain" "the node refused" "$data/bchreg" btcreg
INTERVAL=50 MARGIN=10 SNAPSHOTS="120:$(printf '0%.0s' {1..64})" \
  expect_refusal "a snapshot of another block" "not that of the snapshot" "$data/btcreg" btcreg
INTERVAL=50 MARGIN=300 expect_refusal "a tip too low" "not 300 blocks below" "$data/btcreg" btcreg
INTERVAL=0 expect_refusal "an interval of 0" "INTERVAL" "$data/btcreg" btcreg
MARGIN=x expect_refusal "a margin that is no number" "not a number" "$data/btcreg" btcreg

# Answers changed one at a time, in a copy.
copy() {
  rm -rf "$work/copy"
  cp -r "$data/btcreg" "$work/copy"
}
copy
sed -i 's/"synced": true/"synced": false/' "$work/copy/getindexinfo_coinstatsindex.txt"
INTERVAL=50 MARGIN=10 expect_refusal "an index not synced" "not synced" "$work/copy" btcreg
copy
echo '{}' >"$work/copy/getindexinfo_coinstatsindex.txt"
INTERVAL=50 MARGIN=10 expect_refusal "no index" "missing or not synced" "$work/copy" btcreg
copy
sed -i 's/"bestblock": "./"bestblock": "f/' "$work/copy/gettxoutsetinfo_muhash_$(at 50).txt"
INTERVAL=50 MARGIN=10 expect_refusal "an answer for another block" "answered for block" "$work/copy" btcreg
copy
sed -i 's/"height": 100/"height": 101/' "$work/copy/gettxoutsetinfo_muhash_$(at 100).txt"
INTERVAL=50 MARGIN=10 expect_refusal "an answer for another height" "answered for height" "$work/copy" btcreg
copy
sed -i 's/"muhash": "\(.\{10\}\)/"muhash": "\1zz/' "$work/copy/gettxoutsetinfo_muhash_$(at 150).txt"
INTERVAL=50 MARGIN=10 expect_refusal "a value that is not 64 hex digits" "not a commitment" "$work/copy" btcreg
copy
rm "$work/copy/gettxoutsetinfo_muhash_$(at 200).txt"
INTERVAL=50 MARGIN=10 expect_refusal "a call the node refuses" "the node refused" "$work/copy" btcreg

if [ "$failures" -gt 0 ]; then
  echo "$failures failed" >&2
  exit 1
fi
echo "all passed"
