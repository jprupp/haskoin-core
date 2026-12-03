# The mempool of Bitcoin Core

`Haskoin.Validation.BitcoinCore.Mempool.*`: the pool (FeeFrac, BitSet,
Random, Linearize, TxGraph, Pool), the relay rules on it (Accept, Rbf,
Packages, Truc, Ephemeral, Reorg), the download state (Orphanage,
TxRequest, TxDownload), their specs under
`test/Haskoin/Validation/BitcoinCore/Mempool/`, the group `mempool` of
`bench/Bench.hs` and `doc/validation/mempool-bitcoin-core.md`. The design,
and what is exact, are in that page: read it first.

## Where the node's code is

- The reference source is the cluster mempool with the spanning forest
  linearization and its cost model (`SFLDefaultCostModel`), not the older
  candidate search: `cluster_linearize.h` has no `LinearizationChunking`,
  `Linearize` returns a cost, and `MakeTxGraph` takes a fallback order.
- `TxGraph` keeps the laziness of `txgraph.cpp` on purpose: the node counts
  64 bytes for each chunk of a cluster that was ordered, and `TrimToSize`
  reads that count. A `Pool` that orders more or less than the node at
  that point counts another memory: `PoolFullSpec` fails on `usage`.

## The memory count (`dynamicMemoryUsage`)

- The sizes are those of 64-bit Linux with libstdc++: `CTxIn` 112 (its
  `prevector` is aligned as a pointer), `CTxOut` 48, `CTransaction` 128,
  `CTxMemPoolEntry` 136, `TxGraphImpl::Entry` 80, clusters 48 and 104.
- A wrong size shows in `PoolCoreSpec` as a `usage` off by a multiple of 16.
- `txns_randomized` is counted by its capacity: `randomizedCapacity`
  doubles when full and shrinks to the size when under half, as the vector
  does in `removeUnchecked`.

## Tests against the node

- A regtest node runs `CTxMemPool::check` after every transaction
  (`-checkmempool` is on there), which orders every cluster. `PoolFullSpec`
  starts its node with `-checkmempool=0`, to compare the lazy state of a
  node of the main network. With the default, `settle` after each call.

- A query of the node changes its lazy state: `getrawmempool` (either
  form) orders every cluster. Mirror it with `settle` on the pool before
  comparing `usage`, as `compareAll` and `fill` of `PoolCoreSpec` do.
  `getmempoolinfo` needs no mirror.
- `getblocktemplate` keeps its template for five seconds unless the tip
  moved: compare it only at the first call or after a block (`compareAll
  True`).
- The node enforces 25 ancestors and descendants before the cluster limit
  of 64: start it with `-limitancestorcount=100 -limitdescendantcount=100`
  to reach the cluster limits. `-maxmempool` must be at least 40 times
  `-limitclustersize`, in bytes, or the node does not start.
- A funding transaction larger than `-limitclustersize` is refused with
  `too-large-cluster`: 480 outputs fit in 20 kvB.
- A unit test of Core after `SeedRandomForTest(SeedRand::ZEROS)`: `m_rng` is
  ChaCha20 keyed with the first 32 bytes of ChaCha20 of a zero key, and each
  later `GetRandHash` (a new `FastRandomContext`) takes the next 32 bytes.
  `coreRandom` of `RollingSpec` does it; Bitcoin Cash Node's tests differ.

## Writing code here

- `HM.size`, `IM.size` and `IS.size` walk the whole map: `poolSize` counts
  the index by time, a `Set`. One `HM.size` in `addNewTransaction` made the
  pool of 200,000 of the benchmark take minutes to build.
- The benchmark: `stack bench --work-dir .stack-work-bench
  --benchmark-arguments '-p mempool'` runs 85 s, after a release build of
  twenty minutes from nothing. Its figures are in the README.

- Two records of `Pool` share field names (`NewEntry`, `Entry`,
  `PrioritisedTransaction`): a record update of such a field does not
  compile. Rebuild the value, as `withModifiedFee` does.
- A local function that takes a record and uses `x.field` needs a type
  signature or a pattern signature (`ScopedTypeVariables`); see the
  working notes of `CLAUDE.md` on `HasField`.
- `LinearizeSpec` exports its generators and models (`genDepGraph`,
  `exhaustiveLinearize`); `TxGraphSpec` has the model of the fuzz target
  (`Sim`, `step`, `finalChecks`). A new operation of `TxGraph` gets a case
  in `step`.
- Mutation checks that were seen to fail: the `Missing` case of
  `clearLocator` dropped (`TxGraphSpec`, the property), and `memoryUsage`
  of `Pool.hs` made to `settle` first (`PoolFullSpec`, on `usage`).

## The relay rules and the model (`Accept`, `Interface`, `ReferencePool`)

- A new check of acceptance, on either chain: gate it on `ctx.trusted` (`opts.trusted` on
  Bitcoin Cash) or not, and update the list "#trusted" in the header of both `Mempool.Accept`.
  Specs: `TrustedSpec`, and `trustedTests` of BCHN's `MempoolSpec`.
- The rules call the pool through the class `MempoolEngine` only so that
  `NodeSpec` can run them on the model too. A new function of `Pool` that
  the rules need is a method of the class, an entry of the instance of
  `Pool` and one of `RefPool` (test suite), with the same name and type.
- `Staged p` is an injective type family: a function that takes only a
  `Staged p` needs no type application.
- A step of `NodeSpec` goes through `onBoth`, which runs it on both pools,
  compares and settles. A step that reads the `IORef` before `onBoth` and
  writes it after undoes the step.
- The model never fills and its `updateTransactionsFromBlock` does nothing:
  `fullSpec` runs with `withModel = False`.
- A block mined after `invalidateblock` of one with the same transactions
  and time is that block, and `generatetodescriptor` fails: `mineStep`
  moves `setmocktime` by ten minutes first. The library takes its time from
  the same clock (`World.clock`), which expiry and the fee decay need.
- The block that `invalidateblock` takes off holds what the pool held when
  it was mined: a scenario that counts the pool after it starts with
  `fresh` and mines only its own transactions.
- Each group of `NodeSpec` is a top `describe` with a node of its own, so
  that `haskell-dev` runs them in separate processes. Run one with
  `--match "/Haskoin.Validation.BitcoinCore.Mempool.Node/Mempool rules
  against Bitcoin Core, <group>/"` (on one line).
- `orphanSpec` talks to the node as a peer (`test/PeerWire.hs`). It answers
  the pings of the node (`listen`): each `mineStep` moves the clock of the
  node by ten minutes, and a ping unanswered for twenty closes the
  connection, which shows as no `getdata` and a `Closed`.
- `haskell-dev test X > log`: never pipe it into `head`. And a spec process
  that sleeps with one second of CPU is a value that depends on itself (an
  entry built from its own handle did that): run the binary with `--match`
  on a pure spec to see where it stops.
- A benchmark of acceptance: entries of `corePoolOf` have times 0 to
  200,000, so a context time far later expires the whole pool at the first
  acceptance; and a coin set that holds an output of the transaction under
  test makes it `txn-already-known`.
