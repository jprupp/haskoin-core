# The mempool of Bitcoin Core

This page explains the mempool engine of haskoin-core: what a cluster
mempool is, what was ported from Bitcoin Core 32.1, how the port is laid
out, and which of its answers are exactly those of the node. It is written
for a reader who knows what a mempool is for but has not read
`txgraph.cpp`.

The engine is the pool itself: the transactions, the order they would be
mined in, what is evicted when the pool is full, and the staging of a
change. What decides whether a transaction may enter (`MemPoolAccept`,
replacement by fee, packages, TRUC, ephemeral dust) is built on top of it
and is not on this page.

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

## What is ported

Six modules, under `Haskoin.Validation.BitcoinCore.Mempool`:

| Module      | From the node                                      | What it is                                      |
|-------------|----------------------------------------------------|-------------------------------------------------|
| `FeeFrac`   | `util/feefrac.h`, `util/feefrac.cpp`               | Fees over sizes, exact; `compareChunks`         |
| `BitSet`    | `util/bitset.h` (64 positions)                     | The sets of transactions of a cluster           |
| `Random`    | `random.h` (`InsecureRandomContext`)               | The generator of the linearization, bit for bit |
| `Linearize` | `cluster_linearize.h`                              | Graphs, chunks, the spanning forest algorithm   |
| `TxGraph`   | `txgraph.h`, `txgraph.cpp`                         | Clusters, the chunk index, staging, `Trim`      |
| `Pool`      | `txmempool.h`, `txmempool.cpp`, `kernel/mempool_*` | Entries, removals, eviction, fees, change sets  |

`Pool` is the interface for a node; the others are its parts, and are
exported for those who want one of them alone (a wallet that orders a
cluster, a tool that compares two diagrams).

Not ported: the acceptance policy (see above), the file of the mempool
(`mempool.dat`), the signals to wallets and indexes (removals are returned
to the caller), and the lock.

## A value, and the laziness of the node

The node changes its mempool in place, under a lock. The pool of the
library is a value: every change returns a new pool and leaves the old one
as it was. The structures are persistent maps, so a change costs the
logarithm of the size of the pool outside the clusters it touches, and a
copy costs nothing.

Staging shows what this buys. To judge a replacement the node opens a
staging graph, applies the change there, compares, and commits or aborts.
The library has the same staging graph, because the comparison is defined
on it; but to give up a change the caller drops a value, and the pool it
started from was never touched:

```haskell
case stageAddition new (openChangeSet pool) of
  Left _ -> pool
  Right (_, staged0) ->
    let staged = foldl (flip stageRemoval) staged0 conflicts
     in case chunksForRbf staged of
          (Right (old, better), ready)
            | compareChunks better old == Just GT -> fst (applyChangeSet ready)
          _ -> pool
```

The graph of the node is lazy: removals and dependencies are queued, and
clusters are split, merged and ordered only when a question needs them.
The port keeps that laziness, operation by operation, for a reason that
shows from outside: the node counts its memory with whatever it has or has
not computed yet, and evicts on that count. So the functions that change
the pool do the pending work exactly where the node does it. The questions
(`ancestors`, `cluster`, `entryAll`...) are pure and keep nothing; after a
change that leaves work pending, `settle` does that work once and keeps it,
as a node does when it builds a block.

No clock and no hidden state: the two functions that depend on time take it
as an argument (`removeForBlock`, `getMinFee`), and the generator is seeded
from the settings of the pool.

## What is exact, and what is guaranteed

**Exact**: what the library answers is what a node answers.

- The arithmetic: fees of 64 bits over sizes of 32, compared by products of
  96 bits; `EvaluateFeeUp` and `EvaluateFeeDown` with their rounding;
  `CompareChunks`.
- The contents of the pool after every operation, the reason of each
  removal, the totals, the spent outputs, ancestors, descendants and
  clusters, and the cluster limits.
- The memory that the node counts (`getmempoolinfo` → `usage`), and so
  what is evicted under `-maxmempool` and the minimum fee after it. The
  count is that of the release binaries: 64-bit Linux and the GNU C++
  library, for transactions that reached the node over the network or as
  raw transactions. The node counts the capacity of its vectors, so a
  transaction built by its own wallet can count for a few bytes more.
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
  `mempool_tests.cpp`, the tests of `rbf_tests.cpp` on diagrams and
  `calculate_cluster` of `miniminer_tests.cpp`.
- The fuzz targets of the node as QuickCheck properties, with their
  models: every topological subset and, for small clusters, every order
  (`fuzz/cluster_linearize.cpp`); a naive graph of ancestor sets compared
  with the real one after each of a series of random operations, staging
  included (`fuzz/txgraph.cpp`).
- Against a node in Podman (`PoolCoreSpec`, `PoolFullSpec`): random graphs
  of real transactions are sent to a regtest node and given to a pool of
  the library, and the two are compared on the order of `getrawmempool`,
  every field of every entry, every cluster and chunk of
  `getmempoolcluster`, `getmempoolfeeratediagram`, the totals, memory and
  minimum fee of `getmempoolinfo`, and the order of `getblocktemplate`;
  again after priorities, replacements (accepted and refused on the
  diagram) and blocks. On a node with a mempool of one megabyte, every
  eviction and every refusal for the fee must be the one the library
  predicts, and the memory count must be the same after each eviction.
  That node runs with `-checkmempool=0`: a regtest node otherwise checks
  its mempool after every transaction, which orders every cluster and
  hides the laziness that a node of the main network has.

## Cost

`stack bench --benchmark-arguments '-p mempool'` times the operations of a
node on pools of 2,000 and of 200,000 transactions; the README gives the
figures. A change costs the same on both, within the logarithm of their
sizes, since it touches only its clusters and the indexes of the pool.
