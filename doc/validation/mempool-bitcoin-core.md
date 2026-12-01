# The mempool of Bitcoin Core

This page explains the mempool of haskoin-core for Bitcoin: what a cluster
mempool is, what was ported from Bitcoin Core 32.1, how a program drives
it, and which of its answers are exactly those of the node. It is written
for a reader who knows what a mempool is for but has not read
`txgraph.cpp` or `validation.cpp`.

It has two layers, as in the node. The **pool** holds the transactions in
the order they would be mined, evicts when it is full and stages a change
before it is made (`CTxMemPool` and its transaction graph). The **relay
rules** decide what may enter and what a new transaction replaces
(`MemPoolAccept` and the files of `policy/`). Beside them are the two
things a node needs to fetch transactions from peers: the orphanage and
the download manager. All of it is under
`Haskoin.Validation.BitcoinCore.Mempool`, as separate imports.

## What a cluster mempool is

A mempool holds transactions that spend each other's outputs. A miner wants
the most fees for a block, but cannot take a child without its parents, so
the worth of a transaction depends on its neighbours: a child that pays
well makes its cheap parent worth mining ("child pays for parent"), and a
cheap child is worth nothing to a parent that pays well.

Before it had clusters, Bitcoin Core kept two numbers for each transaction, the
fee rate with all its ancestors and the fee rate with all its descendants,
and used the first to build blocks and the second to evict. The two orders
did not agree with each other, neither was the order a miner would really
choose, and the node could evict a transaction that it would have mined in
the next block. Replacement by fee had the same weakness: its rules
compared fee rates of single transactions, and let through replacements
that made the mempool worse to mine.

The cluster mempool replaces both numbers by one order.

- A **cluster** is a connected component of the graph: transactions linked
  by parents and children, directly or not. Nothing outside a cluster
  changes the order inside it. A cluster holds at most 64 transactions and
  101 000 virtual bytes (`-limitclustercount`, `-limitclustersize`), which
  keeps it small enough to order well.
- A **linearization** is an order of a cluster with every parent before
  its children. Cut into **chunks** (the prefix with the best fee rate,
  then the same on what is left), it says what would be mined together and
  at what rate. A cluster has a best linearization: one whose fee rate
  diagram is nowhere under that of any other.
- The whole mempool is then the chunks of all clusters, sorted by fee
  rate. A block takes chunks from the best; eviction takes the worst
  chunk; and a replacement is good when the diagram of the clusters it
  touches is nowhere worse after it and somewhere better.

One order for mining, eviction and replacement: what is evicted is what
would be mined last, and a replacement is taken only when a miner is better
off with it.

## The modules

| Module | From the node | What it is |
|---|---|---|
| `Pool` | `txmempool.h`, `txmempool.cpp`, `kernel/mempool_*` | Entries, removals, eviction, fees, change sets |
| `TxGraph` | `txgraph.h`, `txgraph.cpp` | Clusters, the chunk index, staging, `Trim` |
| `Linearize` | `cluster_linearize.h` | Graphs, chunks, the spanning forest algorithm |
| `FeeFrac` | `util/feefrac.h`, `util/feefrac.cpp` | Fees over sizes, exact; `compareChunks` |
| `BitSet` | `util/bitset.h` (64 positions) | The sets of transactions of a cluster |
| `Random` | `random.h` (`InsecureRandomContext`) | The generator of the linearization, bit for bit |
| `Accept` | `validation.cpp` (`MemPoolAccept`), `node/transaction.cpp` | Acceptance of a transaction or a package |
| `Rbf` | `policy/rbf.cpp` | Replacement: rules 3, 4 and 5, the feerate diagram |
| `Packages` | `policy/packages.cpp` | The form of a package, its hash, its errors |
| `Truc` | `policy/truc_policy.cpp` | Version 3 transactions (BIP 431) |
| `Ephemeral` | `policy/ephemeral_policy.cpp` | Dust paid for by a child in the same package |
| `Feerate` | `policy/feerate.cpp` | `CFeeRate` as a fraction, `FormatMoney` |
| `Reorg` | `validation.cpp`, `kernel/disconnected_transactions.cpp` | Blocks connected and disconnected |
| `Orphanage` | `node/txorphanage.cpp` | Transactions whose parents are missing |
| `TxRequest` | `txrequest.cpp` | Which peer to ask for which transaction, and when |
| `TxDownload` | `node/txdownloadman_impl.cpp` | The two above with the filters of recent refusals |
| `Interface` | (none) | The pool as a class, for the tests only |

Two pieces are shared with the rest of the library and with the mempool
of Bitcoin Cash Node: the rolling Bloom filter of the filters of recent
refusals (`Haskoin.Network.Bloom.Rolling`: `CRollingBloomFilter` is the
same algorithm in both nodes, and one module serves both), and the
SipHash of the priorities of `TxRequest`.

Not ported: the file of the mempool (`mempool.dat`), the signals to
wallets and indexes (removals are returned to the caller), the fee
estimator, the lock, and `MiniMiner` (`node/mini_miner.cpp`), which only
the wallet of the node uses, to price a fee bump.

## The pool

`Pool` is a value. The node changes its mempool in place, under a lock;
here every change returns a new pool and leaves the old one as it was. The
structures are persistent maps, so a change costs the logarithm of the size
of the pool outside the clusters it touches, and a copy costs nothing.
No clock and no hidden state: the functions that depend on time take it as
an argument (`removeForBlock`, `getMinFee`), and the generator is seeded
from the settings of the pool.

A **change set** (`ChangeSet`, the node's `CTxMemPool::ChangeSet`) is how
anything enters. `openChangeSet` opens the staging level of the graph on a
pool; `stageAddition` and `stageRemoval` put the change there; `checkLimits`
says whether every cluster is still within the limits, and `chunksForRbf`
gives the fee rate diagrams of the touched clusters before and after. Then
`applyChangeSet` gives the pool with the change, or `basePool` the pool
without it. Nothing is staged twice: the relay rules build one change set
for a transaction or a package and ask all their questions of it.

The graph of the node is lazy: removals and dependencies are queued, and
clusters are split, merged and ordered only when a question needs them.
The port keeps that laziness, operation by operation, for a reason that
shows from outside: the node counts its memory with whatever it has or has
not computed yet, and evicts on that count. So the functions that change
the pool do the pending work exactly where the node does it. The questions
(`ancestors`, `cluster`, `entryAll`...) are pure and keep nothing; after a
change that leaves work pending, `settle` does that work once and keeps it,
as a node does when it builds a block.

`trimToSize` evicts the worst chunk until the pool fits, and raises the
fee rate under which nothing enters to the rate of what it evicted plus
the incremental relay fee. `getMinFee` gives that rate, which halves every
twelve hours once a block has been connected (every six or three hours in
a pool under a half or a quarter of its size) and drops to nothing under
half the incremental relay fee. Reading it is what makes it decay, in the
node and here: that is why `getMinFee` gives a pool back, and why even a
refused transaction leaves a pool that differs from the one before.

## Acceptance

`acceptToMemoryPool` judges one transaction and `processNewPackage` a
package; `testMempoolAccept` does either without keeping the result, and
`broadcastTransaction` is what `sendrawtransaction` does with a
transaction of the caller's own (a highest fee, a transaction already in
the pool or in a block). Each takes the relay rules (`Policy`), where the
chain stands (`AcceptContext`: the next block, the coins at the tip, the
hashes of the chain by height, the time) and the pool, and gives a verdict
with the pool after it. The settings of the pool (its size, its expiry,
the incremental relay fee) are read from the pool itself: make it with
`poolOptionsFor` so that both layers agree, as the node has one set of
options.

Each check runs where the node runs it, so that the first refusal is the
one the node gives. In order: the rules of one transaction that need no
context, standardness, the lock time; whether it is in the pool already;
its conflicts with the pool; its inputs, in the pool or in the chain
(`txn-already-known`, missing inputs); its relative lock times against the
next block; amounts; the standard rules of inputs and witnesses. There the
transaction is staged in the change set, which gives its entry: the fee
with any priority, the virtual size with the signature operations. Then
the zero fee of a transaction with dust, the signature operations, the fee
rate of a full pool and the minimum relay fee, and the TRUC rules. Then
replacement, the limits of clusters, a replacement that spends what it
replaces, the spends of ephemeral dust, and the scripts with the flags of
relay and of a block. If all pass the change set is applied; then the pool
expires what is too old and trims itself (`limitMempoolSize`), and a
transaction that does not survive that is refused with `mempool full`.

Every refusal is a constructor of `TxError` with the reject string of the
node (`rejectReason`), its class (`txResult`, which tells the peer logic
what to remember) and its debug message (`txStateString`). A package has
`PackageError` and `packageStateString`.

## Replacement

Since version 28 the node replaces any transaction: the signal of BIP 125
is not asked for. A transaction that spends an output that the pool spends
already conflicts with the spender, and would replace it and all its
descendants. It may, when:

- the conflicts are in at most 100 clusters (`getEntriesForConflicts`);
- it pays at least the fees of all it replaces, and on top of them the
  incremental relay fee for its own size (`paysForRbf`);
- with the removals staged, every cluster is within the limits;
- the fee rate diagram of the clusters it touches is nowhere worse and
  somewhere better (`improvesFeerateDiagram`, on `chunksForRbf` and
  `compareChunks`): a miner earns at least as much for every size of block;
- it does not spend what it replaces.

## Packages

A package is a child and its parents (`submitpackage`), given parents
first. Each transaction is first judged alone; those refused only for their
fee, or for an input that another of the package makes, are then judged
together, at the fee rate of the package: a child can pay for a parent that
the pool would refuse alone. A package of one parent and one child may
replace transactions of the pool (package RBF), when neither has another
ancestor in the pool, by the rules above with the fees and size of both,
and when the package pays a better rate than the parent alone.
`testmempoolaccept` with several transactions judges them together with no
replacement and no package fee rate.

## TRUC

A transaction of version 3 (BIP 431, "topologically restricted until
confirmation") may have one unconfirmed parent or one unconfirmed child,
not both and not more; it is at most 10,000 virtual bytes, 1,000 as a
child; and version 3 spends only version 3 among the unconfirmed, and is
spent only by version 3. When the one fault of a new child is that its
parent has a child already, it is judged as a replacement of that sibling
(sibling eviction). A reorganisation does not apply these rules, so it can
leave shapes in the pool that they forbid, as in the node.

## Ephemeral dust

A transaction with an output under the dust threshold is taken when it
pays no fee and a child of the same package spends that output: the dust
cannot stay unspent, because nobody would mine the parent alone. The check
of the spend runs for every transaction against its parents in the package
and in the pool.

## Reorganisations

`Reorg` is the part of connecting and disconnecting blocks that touches
the pool. A block that connects removes its transactions and whatever
conflicts with them (`connectBlock`). A block that disconnects puts its
transactions in a waiting set of at most 20 MB (`disconnectBlock`,
`DisconnectedTransactions`); once the new chain is in place,
`maybeUpdateMempoolForReorg` gives them back to the pool, the oldest first,
judged as new but without the limits of fee, TRUC and dust; links them to
their children in the pool and cuts clusters that this made too large;
then checks every transaction of the pool against the new tip: its lock
time, its relative lock times and the maturity of the coinbase outputs it
spends. The relative lock times are kept as lock points with the block
they were computed on (its height and hash), and are computed again only
when that block left the chain.

## Orphans and download

A transaction whose parent is unknown is an orphan: it cannot be judged
yet. `Orphanage` keeps orphans by peer, within limits of count and weight
that it enforces by evicting from the peer that uses most, and gives back
those that a new transaction may have completed. `TxRequest` decides which
of the peers that announced a transaction is asked for it, and when:
one request at a time, a preferred peer first, a delay for others, an
expiry. `TxDownload` joins the two with three rolling filters (what was
refused lately, what was refused only for its fee, what was confirmed
lately) so that the node does not fetch again what it just refused, and
proposes a package of one parent and one child when an orphan's parent was
refused for its fee. All three are values: time, the tweak of a filter and
the random choices of the node are arguments.

## How a program drives it

The pool, the download manager and a set of disconnected transactions are
three values that the program keeps. In the order a node makes the calls:

**Start.** `newPool (poolOptionsFor policy)`, the download manager of
`TxDownload`, `emptyDisconnected maxDisconnectedTxPoolBytes`.

**A peer announces a transaction (`inv`).** `addTxAnnouncement`. On the
send timer, `getRequestsToSend`, and send `getdata` for what it lists. On
`notfound`, `receivedNotFound`.

**A transaction arrives (`tx`).** `receivedTx`, which says whether to judge
it and whether a package should be tried. Then `acceptToMemoryPool` with
an `AcceptContext` of the tip, or `processNewPackage` for a package; keep
the pool it returns in both cases. Then `mempoolAcceptedTx`, or
`mempoolRejectedTx` (and `mempoolRejectedPackage`), which may name a
package to try. Before each round of messages of a peer, `getTxToReconsider`
gives an orphan of that peer to judge again. Relay what was accepted;
`Removed` and `replaced` name what left.

**A transaction of the program's own.** `broadcastTransaction`.

**A block connects.** `connectBlock` with the time, then `blockConnected`
of the download manager and, when the tip changed, `activeTipChange`.

**A block disconnects.** `disconnectBlock` for each block taken off, last
first, and `blockDisconnected`; `connectBlock` for each block of the new
chain; then once, `maybeUpdateMempoolForReorg` with the context of the new
tip.

**On a timer.** Nothing is needed for correctness: the pool expires and
trims itself after each acceptance. `doWork` improves the order of
clusters that were too hard to order at once, as the node does when idle;
`getMinFee` gives the rate to tell peers (`feefilter`) and decays it.

**To mine.** `assembleBlock` gives the block template.

## What is exact, and what is guaranteed

**Exact**: what the library answers is what a node answers, and a test
against a node shows it.

- The arithmetic: fees of 64 bits over sizes of 32, compared by products of
  96 bits; `EvaluateFeeUp` and `EvaluateFeeDown` with their rounding;
  `CompareChunks`.
- The verdict on a transaction or a package: accepted or not, the reject
  string and its details, the size, the fee, the effective fee rate and the
  transactions it counts, what was replaced.
- The contents of the pool after every operation, the totals, the spent
  outputs, ancestors, descendants and clusters, and the cluster limits.
- The memory that the node counts (`getmempoolinfo` → `usage`), and so
  what is evicted under `-maxmempool`, the refusals `mempool full` and
  `mempool min fee not met`, and the minimum fee as it rises and decays.
  The count is that of the release binaries: 64-bit Linux and the GNU C++
  library, for transactions that reached the node over the network or as
  raw transactions. The node counts the capacity of its vectors, so a
  transaction built by its own wallet can count for a few bytes more.
- Expiry, and what a reorganisation gives back to the pool and drops.
- For one peer: which orphans are kept, which parents the peer is asked
  for and when, what enters the pool when a parent arrives, the child of
  a refused parent, and what leaves an orphanage that is too heavy.
- The order of every cluster that the node proves optimal, and with it the
  mining order of the whole pool, the chunk fee rates, the diagrams, the
  block template and the eviction order. An optimal order is a function of
  the graph and of the transaction ids alone: the node documents and tests
  this, and so does the library.
- With the same seed, graph, budget and input order, `linearize` makes the
  same random choices as the node and stops at the same cost.

**Guaranteed by invariant, not equal**: three places where two nodes can
differ from each other, and the library from both.

- A cluster whose best order is not found within the budget
  (`ACCEPTABLE_COST`, 75 000 units) keeps the best order found so far. It
  is a valid linearization, with connected chunks, at least as good as the
  order before the change; which one depends on the seed, which the node
  draws at random. In the trials that the tests of the node record
  (`MaxOptimalLinearizationCost`), no cluster of up to 22 transactions
  needed more than the budget, and the hardest of 64 needed fifteen times
  as much. The node then improves such a cluster in the background
  (`DoWork`), and so does `doWork`. Set `linearizeCost` higher to solve
  more clusters at once.
- `Trim`, which cuts clusters that a reorganisation made too large, picks
  among transactions of equal chunk fee rate and size by the positions of
  the node's memory. The library picks the older one. Both remove a set
  that brings every cluster within the limits and that holds all its own
  descendants.
- The order in which one call removes several transactions, where the node
  follows its memory (`removeRecursive`, `removeForBlock`'s conflicts,
  `removeForReorg`). The set removed is the same.
- `txn-already-known`: the node gives it when an input is missing and an
  output of the transaction is in its cache of coins, a detail of its
  memory. The library gives it when an output is in the coin set that the
  caller passes.
- The memory of the set of disconnected transactions: the transactions are
  counted as the node counts them, the buckets of its hash map, which
  depend on how it grew, as one for each transaction.
- The request tracker with several peers (who is asked first, the delays,
  the expiry of a request) and the filters of recent refusals are tested by
  the unit tests of the node, not against a running node. The order of the
  candidates of one hash in `getCandidatePeers` is by announcement, where
  the node keeps no order among equals.

### The seed

The node has two generators in this code. The linearization algorithm draws
from a fast one (`InsecureRandomContext`) that is seeded for each run; the
graph draws those seeds, and the cluster that `DoWork` improves next, from
the secure generator of the node. The library ports the first bit for bit
and replaces the second by a generator of the same kind, seeded from the
field `seed` of the settings of the pool.

The seed can change one thing: the order of a cluster that is not solved
within the budget, as said above, and through that order the chunks that
are mined or evicted from that cluster. It cannot change a limit, the
memory count, or anything about a solved cluster.
The tests of the node are built on the same fact. Its fuzz targets fix the
seed of the process (`SeedRandomStateForTest`), and its unit tests run each
graph two hundred times with fresh seeds and ask for the same optimal order
every time (`TestOptimalLinearization`). The tests of the library run each
of those graphs with eight seeds, and its properties draw a seed for each
case.

## How it is tested

- The unit tests of the node, with their values: `feefrac_tests.cpp`,
  `cluster_linearize_tests.cpp` (its 227 graphs with their optimal orders
  are in `data/cluster_linearize_optimal.txt`), `txgraph_tests.cpp`,
  `mempool_tests.cpp`, the tests of `rbf_tests.cpp` on diagrams,
  `calculate_cluster` of `miniminer_tests.cpp`, `orphanage_tests.cpp`,
  and `rolling_bloom` of `bloom_tests.cpp` (the filters of recent
  refusals), with the node's counts of false positives: the test draws
  its data and tweaks as the node's random source does after
  `SeedRandomForTest(SeedRand::ZEROS)`, ChaCha20 keyed with zeros, then
  a new ChaCha20 for each 32 bytes of it (`RollingSpec`).
- The fuzz targets of the node as QuickCheck properties, with their
  models: every topological subset and, for small clusters, every order
  (`fuzz/cluster_linearize.cpp`); a naive graph of ancestor sets compared
  with the real one after each of a series of random operations, staging
  included (`fuzz/txgraph.cpp`).
- The pool against a node in Podman (`PoolCoreSpec`, `PoolFullSpec`):
  random graphs of real transactions are sent to a regtest node and given
  to a pool of the library, and the two are compared on the order of
  `getrawmempool`, every field of every entry, every cluster and chunk of
  `getmempoolcluster`, `getmempoolfeeratediagram`, the totals, memory and
  minimum fee of `getmempoolinfo`, and the order of `getblocktemplate`;
  again after priorities, replacements and blocks. On a node with a small
  mempool, every eviction and every refusal for the fee must be the one
  the library predicts. That node runs with `-checkmempool=0`: a regtest
  node otherwise checks its mempool after every transaction, which orders
  every cluster and hides the laziness that a node of the main network has.
- The relay rules against a node in Podman (`Mempool/NodeSpec`): scenarios
  of `sendrawtransaction`, `testmempoolaccept`, `submitpackage`,
  `prioritisetransaction`, blocks, `invalidateblock` and `reconsiderblock`,
  given to the node and to the library in the same order. After each step
  the answers are compared (the error message; verdict, reject string,
  details, package error, size, fee, effective fee rate and the witness ids
  it counts; what was replaced), then the pools (ids, sizes, fees, modified
  fees, counts of ancestors and descendants). They cover single
  transactions, replacement, TRUC, ephemeral dust, packages and package
  replacement, the highest fee rate of the caller, and reorganisations
  (a transaction that comes back, alone or as the parent of one in the
  pool; a block put back; coinbase maturity, lock time and relative lock
  time). Two more nodes run with `-maxmempool=5` (the pool fills, refuses
  with `mempool full` and `mempool min fee not met`, evicts for a better
  transaction, takes a package at its package rate, and its minimum fee
  decays to nothing after blocks) and with `-mempoolexpiry=1`.
- Orphans against a node in Podman (the last group of `Mempool/NodeSpec`):
  a test peer speaks the peer-to-peer protocol to the node and sends it
  transactions whose parents it does not have. After each, `getorphantxs`
  must list the orphans of the library, and the `getdata` that the node
  sends the peer must ask for the parents that the download manager lists.
- The same scenarios run on a second pool, the model of
  `Mempool/ReferencePool` in the test suite: a map of entries, with
  clusters found by walking the graph and chunks by trying every closed
  subset. It must give the answers of the pool of the library at every
  step. The relay rules reach the pool through the class `MempoolEngine`
  for this reason alone.

## Cost

`stack bench --benchmark-arguments '-p mempool'` times the operations of a
node on pools of 2,000 and of 200,000 transactions, and the acceptance of
transactions, scripts included, into a pool of 200,000; the README gives
the figures. A change costs the same on both sizes, within the logarithm
of their ratio, since it touches only its clusters and the indexes of the
pool.
