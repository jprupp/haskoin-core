# The relay rules of a mempool (Bitcoin Core 32.1)

The modules `Haskoin.Validation.BitcoinCore.Mempool.*` other than the
engine (`FeeFrac`, `Linearize`, `TxGraph`, `Pool`) are the policy side of a
mempool: what may enter, what a new transaction replaces, what a block does
to the pool, and which transactions to fetch from peers and which to keep
while their parents are missing. They are ports of `MemPoolAccept` and
`MaybeUpdateMempoolForReorg` of `validation.cpp`, of `policy/rbf.cpp`,
`policy/packages.cpp`, `policy/truc_policy.cpp`,
`policy/ephemeral_policy.cpp`, `kernel/disconnected_transactions.cpp`,
`node/txorphanage.cpp`, `txrequest.cpp`, `node/txdownloadman_impl.cpp` and
`CRollingBloomFilter` of `common/bloom.cpp`.

## Layout

```
Mempool.Interface     the class MempoolEngine: what the rules ask of a pool
Mempool.Feerate       CFeeRate as a fraction, FormatMoney
Mempool.Packages      the rules of form of a package, its hash, its errors
Mempool.Truc          version 3 transactions (BIP 431), sibling eviction
Mempool.Ephemeral     dust paid for by a child in the same package
Mempool.Rbf           replacement: rules 3, 4 and 5, the feerate diagram
Mempool.Accept        AcceptToMemoryPool, ProcessNewPackage, testmempoolaccept
Mempool.Reorg         blocks connected and disconnected, MaybeUpdateMempoolForReorg
Mempool.RollingBloom  CRollingBloomFilter, bit for bit
Mempool.Orphanage     TxOrphanage: limits by peer, eviction, work sets
Mempool.TxRequest     TxRequestTracker: the announcement state machine
Mempool.TxDownload    TxDownloadManagerImpl: the filters, orphans, 1p1c
```

## Design

**Pure state machines.** The node keeps its mempool, its orphanage and its
filters in mutable objects behind locks. Here each is a value: an operation
takes the state and gives the state after it, with its result. What the node
reads from outside (its clock, its random numbers, its coins, its chain) is
an argument: the time in seconds or microseconds, the tweak of a filter when
it is made or reset, the choice among the announcers of an orphan, the key of
the SipHash of the tracker, the coin set at the tip and the hashes of the
blocks of the chain (`AcceptContext`).

**The pool behind a class.** The rules need a few questions of the pool and a
few changes to it, listed in `MempoolEngine` with the name of the function of
the node each stands for: lookups by id and witness id, the spender of an
outpoint (`mapNextTx`), ancestors and descendants, the number of clusters,
the fee rate of a full pool, and on a change set the limits of clusters and
the feerate diagrams before and after it. A change set is a plain value
(`ChangeSet`), built by the rules and applied only when every rule passed,
as the node stages a `CTxMemPool::ChangeSet`. The engine of the library
answers these questions; so does the model of the tests (below), which is
why the rules could be compared with the node before the engine existed.

**The order of the node.** Each check runs where the node runs it, so that
the first refusal is the one it gives. `preChecks` runs, in order: the rules
of one transaction (`checkTransaction`, `isStandardTx`, the size, the lock
time); `txn-already-in-mempool` and `txn-same-nonwitness-data-in-mempool`;
the conflicts with the pool (`bip125-replacement-disallowed` where no
replacement is allowed); the inputs (`txn-already-known`, missing inputs);
the relative lock times against the next block; `checkTxInputs`; the
standard rules of the inputs and witnesses; the zero fee of a transaction
with dust; the signature operations; the fee rate of a full pool and the
minimum relay fee; the TRUC rules, which may name a sibling to evict. Then
the rules of replacement, the limits of clusters, a replacement that spends
what it replaces, the highest fee rate the caller allows, the spends of
ephemeral dust, and the scripts with the flags of relay and of a block.

**Full replacement.** Since version 28 the node replaces any transaction:
the signal of BIP 125 is not asked for. Since version 30 a replacement must
touch at most 100 clusters, pay the fees of all it replaces and the
incremental relay fee for its own size, and strictly improve the feerate
diagram of the clusters it touches (`improvesFeerateDiagram`,
`compareChunks`).

**Fee rates as fractions.** `CFeeRate` holds a fee and a size since version
30, and compares as a fraction. `Feerate` does the same; the per-kvB
`FeeRate` of `Policy` stays the type of settings.

**Errors as the node writes them.** Every refusal of a transaction is a
constructor of `TxError` (extended with the refusals that need a mempool),
with its reject string (`rejectReason`), its class (`txResult`, which tells
the peer logic what to remember) and, new here, its debug message
(`rejectDetails`, `txStateString`): `testmempoolaccept` shows it in
`reject-details`, `sendrawtransaction` in its error. A package has
`PackageError`, with `packageStateString` for `package_msg`.

## Choices between readings

- **`txn-already-known`.** The node gives it when an input is missing and an
  output of the transaction is in its cache of coins, a detail of its memory.
  The library gives it when an output is in the coin set the caller passes.
- **The memory of disconnected transactions.** `DisconnectedBlockTransactions`
  drops the most recent transactions past 20 MB, counted with the allocator
  of the node. `txRecursiveUsage` follows `core_memusage.h` on a 64-bit
  system; the buckets of the hash map, which depend on how it grew, are
  counted as one for each transaction.
- **Lock points.** A `LockPoints` keeps the height of the block it was
  computed against beside its hash, so that `TestLockPointValidity` can ask
  the chain by height. A block the caller could not name makes the lock
  points be computed again after a reorganisation, which gives the same
  verdict.
- **The order of candidates of a hash** in `getCandidatePeers`: the node
  orders waiting candidates by an index that keeps no order among equals;
  the library orders them by announcement.

## Where the protocol machines would call them

`Haskoin.Network.Protocol` has the machines of the messages, not the relay
logic. A node built on them would call, on `inv`, `addTxAnnouncement`; on
its send timer, `getRequestsToSend` and send `getdata`; on `notfound`,
`receivedNotFound`; on `tx`, `receivedTx`, then `acceptToMemoryPool` (or
`processNewPackage` for the package `receivedTx` or `mempoolRejectedTx`
proposes), then `mempoolAcceptedTx` or `mempoolRejectedTx` (and
`mempoolRejectedPackage`); before each message loop, `getTxToReconsider` for
the orphans of the peer; on a block, `connectBlock` and `blockConnected`,
`activeTipChange`; on a disconnected block, `disconnectBlock`,
`blockDisconnected`, then `maybeUpdateMempoolForReorg` once the new chain is
in place; on a peer that connects or leaves, `connectedPeer` and
`disconnectedPeer`.

## Tests

- `Mempool/NodeSpec` runs 33 scenarios on a regtest node of Bitcoin Core 32.1
  in Podman and on the library in the same order, comparing after each step
  the answers of `sendrawtransaction` (the error message), `testmempoolaccept`
  (verdict, reject string, details, package error, size, fee, effective fee
  rate and the witness ids it includes) and `submitpackage` (message, the
  result of each transaction, what was replaced), then the two pools
  (`getrawmempool`: ids, sizes, fees, modified fees). The scenarios cover:
  a transaction again and with another witness, a missing input, a
  transaction already in a block, the minimum relay fee at its boundary,
  dust; replacement with fewer fees, at the incremental relay fee and one
  under, with descendants, a diagram that gets worse, a prioritised
  conflict, a replacement that spends what it replaces, conflicts in 101
  clusters; TRUC inheritance both ways, too big, a child too big, a third
  generation, sibling eviction paid and not paid; ephemeral dust alone, spent
  by its child, left unspent; packages: CPFP, unsorted, duplicates,
  conflicts, over the weight, a test package that conflicts with the pool, a
  parent already in the pool, a parent that breaks a block rule, package
  replacement and its three refusals; reorganisations: a transaction that
  comes back, a coinbase spend made immature, a lock time made non-final.
- The pool of these scenarios is the model of
  `Mempool/ReferencePool` (tests only): clusters by walking the graph, and
  the chunks of a cluster by choosing, again and again, the closed set of
  the best fee rate among all of them, the optimal order for small clusters.
- `Mempool/RelaySpec` ports `feerate_chunks_utilities` (`rbf_tests.cpp`) and
  the orphanage tests (`orphanage_tests.cpp`: `multiple_announcers`,
  `peer_worksets`, `same_txid_diff_witness`, `get_children`,
  `too_large_orphan_tx`, `process_block`), the guarantees of `rolling_bloom`,
  and tests of the package rules, fee rates, SipHash and the tracker.

## Not done

- **Orphan resolution against the node.** Orphans reach a node only over the
  network; the scenarios use RPC. The orphanage, the tracker and the
  download manager are tested by unit tests only.
- **Unit tests that need the random generator of the node.** The counts of
  false positives of `rolling_bloom` (71 and 3) and the random scenarios of
  `txrequest_tests.cpp` depend on the ChaCha20 generator of the node and its
  seeds; the guarantees they check are tested, not the counts. Most of
  `txpackage_tests.cpp`, `txvalidation_tests.cpp`, `mempool_tests.cpp`,
  `txdownload_tests.cpp` and `peer_dos_limits` are not ported: their cases are
  covered by the scenarios against the node where RPC reaches them.
- **The fee rate of a full pool, expiry and trimming** are the engine's;
  the model pool never fills, so the scenarios do not reach `mempool full` or
  `mempool min fee not met`.
- **`maxfeerate` of `submitpackage`** (`max feerate exceeded`) is ported and
  not compared: the scenarios send no limit.
