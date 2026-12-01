# The mempool of Bitcoin Cash Node

`Haskoin.Validation.BitcoinCashNode.Mempool.*`, `Haskoin.Network.Bloom.Rolling`
and their specs (`MempoolSpec`, `DsproofSpec`, `TxRequestSpec`, `RelaySpec`,
`MempoolNodeSpec`, `RollingSpec`). The design is in
`doc/validation/mempool-bitcoin-cash-node.md`.

## Running the specs

- `haskell-dev test BitcoinCashNode.Mempool` also runs `MempoolNodeSpec`
  (the word matches both): 145 s with the node. `MempoolSpec` alone:
  `--match "/Haskoin.Validation.BitcoinCashNode.Mempool/"`.

## Comparing with the node (`MempoolNodeSpec`)

- `getblocktemplate` (template mode) fails on regtest without peers unless the
  node runs with `-allowunconnectedmining=1`.
- The node keeps a template for 5 s of its clock while the tip stays: with
  `setmocktime` it never changes. Move both clocks 6 s before each call.
- The node expires orphan proofs from a task of real time (every minute)
  against its mock clock: after a jump of the clock, compare orphans no more.
- `sendrawtransaction` errors read `reason, debug (code N)`: compare the
  reason and the code only. A transaction already in the mempool succeeds.

## Writing tests of the pool

- `Entry` and `LockPoints` both have `time`: a record update of `time` is
  ambiguous. Build the entry with `newEntry`, which takes the time.
- `memusage` sizes: a change of the formulas of `Mempool.Usage` shows in
  `getmempoolinfo` `usage` of `MempoolNodeSpec` and in the usage test of
  `MempoolSpec`; `mempool_tests.cpp` alone does not catch it.
