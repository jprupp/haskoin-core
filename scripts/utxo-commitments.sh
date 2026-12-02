#!/usr/bin/env bash
#
# Print the commitments to the coin set that haskoin-core pins for a network
# (the field utxoCommitments of its Network, in
# src/Haskoin/Network/Constants.hs), read from a node of that network, in
# the Haskell syntax of that field, ready to paste.
#
# Usage: scripts/utxo-commitments.sh NETWORK CLI [ARG...]
#
#   NETWORK  the name of the network in haskoin-core: btc, btctest,
#            btctest4, btcreg, bch, bchtest3, bchtest4, bchreg
#   CLI ...  the command line of bitcoin-cli for the node, with its options,
#            for instance: bitcoin-cli -datadir=/srv/bitcoin
#
# The node must be Bitcoin Core on a network of Bitcoin, Bitcoin Cash Node on
# one of Bitcoin Cash, with its index of coin statistics built
# (-coinstatsindex=1) up to its tip. The value of a height is that of the set
# after the block of that height: `gettxoutsetinfo muhash HEIGHT` (field
# muhash) on Bitcoin, `gettxoutsetinfo ecmh HEIGHT` (field ecmh) on Bitcoin
# Cash, which is what Haskoin.Validation.UtxoHash computes.
#
# The heights (doc/validation/README.md, "Pinned commitments"):
#   - the parent of the anchor (anchor height - 1; 0 where the anchor is the
#     genesis block): the entry that lets a caller start at the anchor from a
#     snapshot of the coins;
#   - every multiple of INTERVAL (default 50000) above the anchor;
#   - the heights of the assumeutxo snapshots of Bitcoin Core 32.1
#     (m_assumeutxo_data of src/kernel/chainparams.cpp) on the networks of
#     Bitcoin that the library knows, with their block hashes, so that the
#     coin set of a snapshot of `dumptxoutset` can be checked against a pin
#     of haskoin-core too (Bitcoin Cash Node has no such snapshots);
#   - all of them at most the tip less MARGIN (default 1000), so that no
#     reorganisation can reach a pinned block. A snapshot height above that
#     is left out, with a note on standard error.
#
# Environment:
#   INTERVAL  the spacing of the later heights (default 50000)
#   MARGIN    how far below the tip the last height must be (default 1000)
#   ANCHOR    the height of the anchor, in place of that of the network, for
#             a network made by hand (its hash is then not checked)
#   SNAPSHOTS snapshot heights, as HEIGHT:HASH separated by spaces, in place
#             of those of Bitcoin Core for the network
#
# Every value is checked before it is printed: the node is on the network
# named, holds the anchor of haskoin-core at its height, and answers each
# height for the block it names. Anything else stops the script with a
# message on standard error and nothing on standard output. Requires jq.

set -euo pipefail

die() {
  echo "utxo-commitments: $*" >&2
  exit 1
}

if [ "$#" -lt 2 ]; then
  die "usage: $0 NETWORK CLI [ARG...]"
fi

network="$1"
shift
cli=("$@")
interval="${INTERVAL:-50000}"
margin="${MARGIN:-1000}"

# The chain of each network as getblockchaininfo names it, the kind of the
# commitment, and the anchor of haskoin-core (src/Haskoin/Network/Constants.hs,
# doc/validation/README.md, "The anchors").
# The assumeutxo snapshots are HEIGHT:HASH, from Bitcoin Core 32.1
# (CMainParams, CTestNetParams and CTestNet4Params); those of its regtest
# belong to the chain of its own functional tests, not to a chain of a user.
snapshots=()
case "$network" in
  btc)
    chain=main kind=muhash anchor=709632
    anchor_hash=0000000000000000000687bca986194dc2c1f949318629b44bb54ec0a94d8244
    snapshots=(
      840000:0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5
      880000:000000000000000000010b17283c3c400507969a9c2afd1dcf2082ec5cca2880
      910000:0000000000000000000108970acb9522ffd516eae17acddcb1bd16469194a821
      935000:0000000000000000000147034958af1652b2b91bba607beacc5e72a56f0fb5ee
      965000:00000000000000000001595977e6000ce56129f5c9b4073e31ccc30b90b97da9
    )
    ;;
  btctest)
    chain=test kind=muhash anchor=2011968
    anchor_hash=000000000000eb906ab072652b86b05a1afeb95df53ed5c5a63aa3574e1f1b33
    snapshots=(
      2500000:0000000000000093bcb68c03a9a168ae252572d348a2eaeba2cdf9231d73206f
      4840000:00000000000000f4971a7fb37fbdff89315b69a2e1920c467654a382f0d64786
      5125000:00000000000009ad1946e21cb4f1a6323ee99c89017b59d5166472672b868133
    )
    ;;
  btctest4)
    chain=testnet4 kind=muhash anchor=0
    anchor_hash=00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043
    snapshots=(
      90000:0000000002ebe8bcda020e0dd6ccfbdfac531d2f6a81457191b99fc2df2dbe3b
      120000:000000000bd2317e51b3c5794981c35ba894ce27d3e772d5c39ecd9cbce01dc8
      150000:0000000000d9877342754dea8ec1eb24631517d38e3443c370465ee53a8b7434
    )
    ;;
  btcreg)
    chain=regtest kind=muhash anchor=0
    anchor_hash=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206
    ;;
  bch)
    chain=main kind=ecmh anchor=951145
    anchor_hash=000000000000000000f64dbed68370486f945097ba90b17e30d7bf5c43df7a60
    ;;
  bchtest3)
    chain=test kind=ecmh anchor=1710483
    anchor_hash=00000000078fe0c74ffa0c5221081c34774aa7d17a3c14c36f952f829463f120
    ;;
  bchtest4)
    chain=test4 kind=ecmh anchor=305848
    anchor_hash=00000000601bf68f9927154cf55557b1c08245b4d415658d1cbcd1eb4502dabc
    ;;
  bchreg)
    chain=regtest kind=ecmh anchor=0
    anchor_hash=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206
    ;;
  *)
    die "unknown network: $network"
    ;;
esac

if [ -n "${SNAPSHOTS+set}" ]; then
  read -r -a snapshots <<<"$SNAPSHOTS"
fi
if [ -n "${ANCHOR:-}" ]; then
  anchor="$ANCHOR"
  anchor_hash=""
fi

for n in "$interval" "$margin" "$anchor"; do
  [[ "$n" =~ ^[0-9]+$ ]] || die "not a number: $n"
done
[ "$interval" -gt 0 ] || die "INTERVAL must be above 0"

call() {
  "${cli[@]}" "$@" || die "the node refused: $*"
}

# The node is on the network named.
info="$(call getblockchaininfo)"
their_chain="$(jq -er '.chain' <<<"$info")" || die "no chain in getblockchaininfo"
[ "$their_chain" = "$chain" ] || die "the node is on chain $their_chain, not $chain ($network)"

# Its index of coin statistics has reached its tip.
tip="$(call getblockcount)"
[[ "$tip" =~ ^[0-9]+$ ]] || die "getblockcount gave $tip"
index="$(call getindexinfo coinstatsindex)"
synced="$(jq -r '.coinstatsindex.synced // false' <<<"$index")"
best="$(jq -r '.coinstatsindex.best_block_height // -1' <<<"$index")"
[ "$synced" = true ] || die "the index of coin statistics is missing or not synced (-coinstatsindex=1)"
[ "$best" -ge "$tip" ] || die "the index of coin statistics is at $best, the tip at $tip"

# It holds the anchor of haskoin-core.
if [ -n "$anchor_hash" ]; then
  [ "$anchor" -le "$tip" ] || die "the node is at $tip, below the anchor $anchor"
  their_anchor="$(call getblockhash "$anchor")"
  [ "$their_anchor" = "$anchor_hash" ] || die "block $anchor of the node is $their_anchor, not the anchor $anchor_hash"
fi

# The heights: the parent of the anchor, then the multiples of the interval
# above the anchor, up to the tip less the margin.
last=$((tip - margin))
parent=$((anchor > 0 ? anchor - 1 : 0))
[ "$parent" -le "$last" ] || die "the parent of the anchor, $parent, is not $margin blocks below the tip $tip"
wanted=("$parent")
h=$(((anchor / interval + 1) * interval))
while [ "$h" -le "$last" ]; do
  wanted+=("$h")
  h=$((h + interval))
done
# The snapshots of Bitcoin Core, whose block hashes the node must hold.
declare -A snapshot_hash=()
for s in "${snapshots[@]}"; do
  sh="${s%%:*}"
  if [ "$sh" -le "$last" ]; then
    wanted+=("$sh")
    snapshot_hash[$sh]="${s#*:}"
  else
    echo "utxo-commitments: the snapshot height $sh is not $margin blocks below the tip $tip: left out" >&2
  fi
done
mapfile -t heights < <(printf '%s\n' "${wanted[@]}" | sort -n -u)

# One entry for each height, in the layout of Constants.hs.
entries=()
for h in "${heights[@]}"; do
  hash="$(call getblockhash "$h")"
  if [ -n "${snapshot_hash[$h]:-}" ] && [ "${snapshot_hash[$h]}" != "$hash" ]; then
    die "block $h of the node is $hash, not that of the snapshot of Bitcoin Core, ${snapshot_hash[$h]}"
  fi
  # by block hash: bitcoin-cli of Bitcoin Core 32.1 sends a bare height as a
  # string, which the node refuses ("hash_or_height must be of length 64")
  stats="$(call gettxoutsetinfo "$kind" "$hash")"
  their_height="$(jq -er '.height' <<<"$stats")" || die "no height in gettxoutsetinfo $kind $h"
  their_block="$(jq -er '.bestblock' <<<"$stats")" || die "no bestblock in gettxoutsetinfo $kind $h"
  value="$(jq -er ".$kind" <<<"$stats")" || die "no $kind in gettxoutsetinfo $kind $h"
  [ "$their_height" = "$h" ] || die "gettxoutsetinfo $kind $h answered for height $their_height"
  [ "$their_block" = "$hash" ] || die "gettxoutsetinfo $kind $h answered for block $their_block, not $hash"
  [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || die "not a block hash: $hash"
  [[ "$value" =~ ^[0-9a-f]{64}$ ]] || die "not a commitment: $value"
  entries+=("$h" "$hash" "$value")
done

echo "      -- from scripts/utxo-commitments.sh $network: the parent of the anchor,"
echo "      -- every $interval blocks, and the assumeutxo snapshots of Bitcoin Core,"
echo "      -- up to $margin below the tip ($tip)"
echo "      utxoCommitments ="
first=1
for ((i = 0; i < ${#entries[@]}; i += 3)); do
  if [ "$first" = 1 ]; then
    open="        [ ("
    first=0
  else
    open="          ("
  fi
  echo "$open ${entries[i]},"
  echo "            \"${entries[i + 1]}\","
  echo "            \"${entries[i + 2]}\""
  if [ $((i + 3)) -lt ${#entries[@]} ]; then
    echo "          ),"
  else
    echo "          )"
  fi
done
echo "        ],"
