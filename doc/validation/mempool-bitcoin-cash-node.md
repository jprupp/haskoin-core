# The mempool of Bitcoin Cash Node

This document explains the port of the mempool of Bitcoin Cash Node 29.2.0
in `Haskoin.Validation.BitcoinCashNode.Mempool.*`: what the node's mempool
is, how it differs from the mempool of Bitcoin Core, what the library has of
it, and how exact each part is. The rules that need no mempool
(standardness, the scripts) are in `Haskoin.Validation.BitcoinCashNode.Policy`
and are described in [README.md](README.md).

## Why a mempool in a library

A node that relays transactions must decide, for each one a peer sends,
whether to keep it, pass it on, or refuse it, and its peers judge it by
those decisions: a node that relays what others refuse, or refuses what
others take, is useless at best and banned at worst. The decision depends
on what the node already holds: a transaction that spends the same coin as
one in the mempool is refused; one whose parent is in the mempool is taken;
when the mempool is full, the fee it must pay rises. So relaying exactly as
Bitcoin Cash Node does means keeping a mempool exactly as it does.

The library keeps it as a value. Every operation takes the pool and returns
a new one; the old one is untouched, and the two share most of their
memory. Time, the coins of the chain and the random draws of the node are
arguments, so a test, or a server that wants to replay what happened, gets
the same pool from the same inputs.

## How the pool of Bitcoin Cash Node differs from Bitcoin Core's

Bitcoin Cash Node started from Bitcoin Core's mempool and, in May 2021,
removed most of it. What it kept, and what the library has
(`Haskoin.Validation.BitcoinCashNode.Mempool.Pool`):

- An **entry id** for each transaction, given in the order transactions
  arrive. A transaction always arrives after its parents, so this order is
  topological, and the node relies on it instead of the ancestor
  bookkeeping that Bitcoin Core keeps.
- Two indexes: by entry id, and by **modified fee rate** (the fee with the
  delta of `prioritisetransaction`, by the virtual size), ties to the lower
  id. Mining walks the second from the top; eviction takes from its bottom.
- The parents and children of each entry, the outpoints the pool spends,
  and the fee deltas.
- A size limit **in memory** (`-maxmempool`, 10 MB for each MB of block
  size by default), an expiry of two weeks, and the rolling minimum fee
  that a full pool asks for, which halves every 12 hours after a block
  (every 6 or 3 hours when the pool is under half or a quarter of its
  limit).
- **Double-spend proofs** attached to entries, which Bitcoin Core does not
  have.
- **Virtual sizes**: a transaction with many signature checks counts as
  larger (50 bytes for each check), for its fee rate and for eviction.

What it does not have, all of which Bitcoin Core has:

- No ancestor or descendant counts, sizes or fees for each entry, and no
  limit on them: a chain of unconfirmed transactions may be of any length
  (the differential test sends a chain of 60, the node's tests one of 500).
- No replacement of any kind. The first spend of a coin stays; every later
  one is refused with `txn-mempool-conflict`, and the node may make a
  double-spend proof of the two (below).
- No packages, no ancestor-fee mining, no cluster linearisation: the block
  template takes transactions by their own fee rate, parents first.
- No fee estimator.
- No `removeForReorg`. On a reorganisation the node empties its mempool,
  and takes every transaction back, with those of the disconnected blocks,
  through the same checks as a new transaction, without the limits of fee
  and size. What fails is gone.

## What is ported

- `Mempool.Pool`: `CTxMemPool` (`txmempool.cpp`) and `BlockAssembler::addTxs`
  (`miner.cpp`): entries, indexes, additions, removals with their reasons,
  trimming, expiry, the rolling minimum fee, fee deltas, `check`, block
  templates, and the proofs of the entries.
- `Mempool.Usage`: `memusage.h` and `core_memusage.h`, the memory the node
  counts.
- `Mempool.Accept`: `AcceptToMemoryPoolWorker` (`validation.cpp`) and
  `DisconnectedBlockTransactions` (`txmempool.cpp`): acceptance with the
  reject reasons and codes, and reorganisations.
- `Mempool.DoubleSpendProof`: `dsproof.cpp`, `dsproof_create.cpp` and
  `dsproof_validate.cpp`: proofs, their bytes and ids, creation and
  validation.
- `Mempool.ProofStorage`: `DoubleSpendProofStorage` (`dsproof/storage*.cpp`):
  the proofs of the pool, orphans, their expiry, and the rejected ids.
- `Mempool.Orphanage`: `TxOrphanage` (`txorphanage.cpp`).
- `Mempool.TxRequest`: `TxRequestTracker` (`txrequest.cpp`), which peer is
  asked for which transaction, and when.
- `Mempool.Relay`: the parts of `PeerLogicValidation` (`net_processing.cpp`)
  that handle `inv`, `tx`, `notfound`, `getdata` and `dsproof-beta`.
- `Haskoin.Network.Bloom.Rolling`: `CRollingBloomFilter` (`bloom.cpp`), the
  filter of recent rejects. It is the same class in Bitcoin Core.

### Acceptance

`acceptToMemoryPool` runs the checks of `AcceptToMemoryPoolWorker` in the
node's order, so that a refusal is the node's first refusal, with its
reason, its code and the score it holds against the peer:

1. the transaction alone, standardness, and the lock time and size at the
   next block (a refusal of policy here, code 64, because it may pass
   later);
2. `txn-already-in-mempool` (code 18);
3. each input against the mempool: an input spent by a transaction of the
   pool is a double spend, `txn-mempool-conflict` (code 18). Before
   refusing it, the node makes a double-spend proof of the two
   transactions if the one in the pool has none, checks it, and attaches
   it to that transaction. The refusal carries the id of the proof;
4. the coins: when one is missing, `txn-already-known` (code 18) if the
   chain has an output of the transaction, and otherwise an orphan
   (`missing-inputs`, no code);
5. relative lock times at the next block (`non-BIP68-final`), the coins,
   their forms, the minimum relay fee on the size (`min relay fee not met`,
   code 66), the fee limit of the RPC (`absurdly-high-fee`, code 256), the
   tokens, the scripts;
6. the fee against the minimum of a full pool, on the virtual size
   (`mempool min fee not met`, code 66);
7. the transaction goes in, old ones expire and the pool is trimmed to its
   limit; if that evicts the new transaction, `mempool full` (code 66);
8. orphan double-spend proofs of the coins it spends are validated, and the
   first good one is claimed for it.

The node's `testmempoolaccept` runs the same steps without adding and
without proofs; `sendrawtransaction` adds, makes proofs, and first refuses
a transaction whose outputs are in the chain.

### Double-spend proofs

A proof holds the outpoint and, for each of the two spends, the parts of
the signature hash of Bitcoin Cash that are not the coin (version,
sequence, lock time, and the hashes of the inputs, sequences and outputs)
with the signature. A node that has the coin and the transaction of the
mempool that spends it checks both signatures with the public key of that
transaction: if both verify, the key signed two spends. Only coins of pay
to public key hash are supported, as in the node.

The node makes a proof when it refuses a double spend; checks one that a
peer sends (valid, invalid, or an orphan when it lacks the coin or the
transaction); keeps orphans for 90 seconds, at most 65,535 of them; puts a
proof back among the orphans when its transaction leaves the pool; and
claims an orphan when a transaction that spends its coin arrives.

The protocol machine of the library (`Haskoin.Network.Protocol.BitcoinCashNode`)
already handles the message `dsproof-beta`: it asks its environment
`checkDsProof` for the verdict, which is `receiveProof` of `Mempool.Relay`;
`knownDsProof` is `alreadyHaveProof`; `dsProof` is the store of the pool;
and the notification `NewDoubleSpendProof` is the effect `AnnounceProof`.

## How exact it is

- **Memory.** `dynamicMemoryUsage` is the node's `usage` of
  `getmempoolinfo`, byte for byte, with the sizes of the node's objects on
  64-bit Linux. The differential tests compare it after every step.
- **Eviction and fees.** Trimming, the rolling minimum fee and its decay
  follow the node's arithmetic, floating point included. The node's
  `mempool_tests.cpp` and the differential test of a full pool of 1 MB check
  them.
- **Proofs.** The bytes and the id of a proof are the node's: the
  differential tests compare `getdsproof` with the library's proof, for a
  coin with tokens too.
- **Rolling filter.** The node's test of the filter, with its exact counts
  of false positives, passes with the node's deterministic tweak and data.
- **Order where the node's is not specified.** The node keeps some sets in
  hash tables: the order of independent transactions when it sorts a block
  or a reorganisation, the order of orphan proofs of one outpoint, the
  order of proofs in `getdsprooflist`. The library uses the order given,
  the order of storage, and the order of ids. Any order the library gives
  is one the node could give.
- **Random draws.** The node draws the tweak of a filter, the salt of the
  request tracker and the orphan to evict at random; the library takes them
  as arguments.
- **Left out.** The second run of the scripts with the flags of the next
  block, and the script and signature caches; the node's check that a
  transaction is confirmed reads its cache of coins, which the library
  replaces with the coins of the chain; the memory of the queue of a
  reorganisation counts the buckets of a hash table as one for each entry;
  `getdsproofscore` is computed by `recursiveProofSearch` but not compared
  with the node.

## Tests

- `MempoolSpec`: `mempool_tests.cpp` (eight of its ten tests: the
  frequency of `check` has no counterpart, and the test of the queue of a
  reorganisation reads compressed blocks that are not in the tree; the same
  properties are tested on a block made in the spec) and
  `txvalidation_tests.cpp`.
- `DsproofSpec`: all eight tests of `dsproof_tests.cpp`, with real
  signatures.
- `TxRequestSpec`: `txrequest_tests.cpp` whole (448 scenarios interleaved,
  five times) and the four tests of `orphanage_tests.cpp`.
- `RelaySpec`: the paths of `net_processing.cpp`.
- `Haskoin.Network.Bloom.RollingSpec`: the rolling part of
  `bloom_tests.cpp`, with the exact counts.
- `MempoolNodeSpec`: a real node in Podman, 29 steps on two nodes (a
  mempool of 5 MB and one of 1 MB), comparing after each step the
  verdicts, `getrawmempool true`, `getmempoolinfo`, `getblocktemplate` and
  the double-spend proofs.

The benchmarks of the group `bchn-mempool` of `bench/Bench.hs` measure a
pool of 250,000 transactions: adding, removing for a block, trimming and
building a template.
