# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## [4.0.0] - 2026-12-01

This release validates transactions and blocks, scripts included, by the
rules of Bitcoin Core 32.1 and of Bitcoin Cash Node 29.2.0: see "Added"
below and the new section "Validation" of the README. It is also a major
release on purpose. Most functions that could raise an error out of pure
code now say so in their type, a derivation path cannot hold an index out of
range, and the types of the protocol machines name their node. It needs GHC
9.10 or later.

The comparison below is with 3.0.1. This entry also covers the changes made
after 3.0.0 that 3.0.1 did not carry.

### Breaking changes

Every public signature that changed or went away, by area, and what to write
instead. The sections "Changed" and "Removed" give the reasons.

**Compiler and libraries.** GHC 9.10 or later (`base >= 4.20`), since `idx`
takes a required type argument. secp256k1-haskell 3.1.1 or later (from Hackage), and
libsecp256k1 0.4.0 or later with its `ellswift` module, for the key
exchange of BIP 324: Ubuntu 24.04 ships libsecp256k1 0.2.0, which is too
old; Ubuntu 26.04, Fedora, Homebrew and Nixpkgs ship versions with the
module.

**No monad transformer.** The library no longer depends on `mtl` or
`transformers`, and no function takes or gives a transformer (conduits stay).
The in-memory header store is `HeaderState`, a function over a
`HeaderMemory`: where you wrote `runState`, `evalState` or `execState` of a
header function over a `HeaderMemory`, write `runHeaderMemory`,
`evalHeaderMemory` or `execHeaderMemory`; a header function in `StateT
HeaderMemory IO` runs with `runHeaderMemory` as a pure value first. The
instance `BlockHeaders (StateT HeaderMemory m)` is gone. A walk that stopped
on an error through `ExceptT` takes a comparison that returns `Either`
(`firstGreaterOrEqualEither`, `lastSmallerOrEqualEither`).
`Haskoin.Util.Helpers` no longer exports `liftMaybe` and `liftEither`: write
`either throwError return (maybeToEither e x)` in your own monad, or keep
`Either`. `Haskoin.Network.Protocol` machines and the mempool of Bitcoin
Core keep their types; their monads inside are plain functions now.

**Derivation paths.** The index of a step is a `PathIndex`, 0 to 2^31 - 1,
without the hard bit:

- `Deriv :| 44 :| 0 :/ 1`, with indices of type `KeyIndex`: write
  `Deriv :| idx 44 :| idx 0 :/ idx 1`. An index known only at run time goes
  through `pathIndex :: Word32 -> Maybe PathIndex`.
- The constructors `HardStep` and `SoftStep` are gone: `(:|)` and `(:/)` are
  the constructors now, where they were pattern synonyms.
- `Bip32HardIndex` and `Bip32SoftIndex` hold a `PathIndex`.
- `xPrvChild` and `xPubChild` return a `PathIndex`; `splitKeyIndex` splits
  the field `index` of a key into its hard bit and a `PathIndex`.
- `cycleIndex :: PathIndex -> [PathIndex]`.

**Extended keys.** Every derivation returns `Either String`, and takes a
`PathIndex` where it took a `KeyIndex`. Handle the `Left` where you caught
`DerivationException`:

- `makeXPrvKey :: ByteString -> Either String XPrvKey`.
- `prvSubKey`, `hardSubKey :: XPrvKey -> PathIndex -> Either String XPrvKey`,
  and `pubSubKey :: XPubKey -> PathIndex -> Either String XPubKey`.
- `prvSubKeys`, `hardSubKeys` and `pubSubKeys` give `Either String` of
  their list.
- `derivePath :: DerivPathI t -> XPrvKey -> Either String XPrvKey` and
  `derivePubPath :: SoftPath -> XPubKey -> Either String XPubKey`. Write them
  in place of `tryDerivePath` and `tryDerivePubPath`, which are gone.
- `deriveAddr`, `deriveWitnessAddr` and `derivePathAddr` give `Either String`
  of their pair, and `deriveAddrs`, `deriveWitnessAddrs` and
  `derivePathAddrs` `Either String` of their list.
- `deriveMSAddr`, `deriveMSAddrs`, `derivePathMSAddr` and `derivePathMSAddrs`
  take a `PathIndex`.

**Nested SegWit addresses.** They take the network first, and give no
address where it has no SegWit:

- `p2shP2wpkhAddr :: Network -> Hash160 -> Maybe Address`.
- `pubKeyCompatWitnessAddr :: Network -> PublicKey -> Maybe Address`.
- `payToNestedScriptAddress :: Network -> ScriptOutput -> Either String Address`.
- `xPubCompatWitnessAddr :: Network -> XPubKey -> Maybe Address`.
- `deriveCompatWitnessAddr ::
  Network -> XPubKey -> PathIndex -> Either String (Address, PubKey)`, and
  `deriveCompatWitnessAddrs` likewise with a list.

**Other addresses.** `Address` has no `MarshalJSON Network` instance: write
`addrToJSON net` and `addrToEncoding net`, which give `Maybe`, and
`addrFromJSON net`. `Word5` no longer exports its constructor and has no
`Ix` instance.

**Blocks and headers.** A walk down a store that lacks a block, and the
difficulty rules on a network made by hand, give an error value:

- `nextWorkRequired`, `nextWorkRequiredWith`, `nextPowWorkRequired`,
  `nextEdaWorkRequired`, `nextDaaWorkRequired` and `nextAsertWorkRequired`
  give `m (Either String Word32)`.
- `getSuitableBlock` and `lastNoMinDiff` give `m (Either String BlockNode)`,
  `getParents` and `blockLocatorNodes` `m (Either String [BlockNode])`,
  `blockLocator` `m (Either String BlockLocator)`, `mtp`
  `m (Either String Timestamp)`, and `asertAnchor`
  `m (Either String (Maybe BlockNode))`.
- `computeTarget` gives `Either String Integer`, and `splitPoint`
  `m (Maybe BlockNode)`.
- `calcNextWork` and `computeAsertBits` give `Maybe Word32`, and
  `encodeCompact :: Integer -> Maybe Word32`.
- `medianTime :: NonEmpty Timestamp -> Timestamp`.
- `mineBlock` and `appendBlocks` give `Maybe` of their header and list.
- `type BlockMap = HashMap BlockHash ShortByteString`; `ShortBlockHash` and
  `shortBlockHash` are gone.
- `getAncestor` keeps its type and its error for a store that lacks a block
  on the way down, now with the hash of the missing block in the message:
  `Nothing` means a height above the block, and nothing else. The new
  `getAncestorEither` gives `Left` for the missing block instead. The
  searches `firstGreaterOrEqual` and `lastSmallerOrEqual`, and their
  `Either` forms, raise the same error for a missing block, rather than
  answer that no block matches.

**Header rules: the anchor is a checkpoint.** `connectBlocks` holds each
network's new field `anchor` as a checkpoint: it refuses a header at the
anchor's height with another hash, and a header at or below that height
once the best chain has passed it. On `btc` (block 709,632) and `btcTest`
(block 2,011,968) this is a new rule, since the Bitcoin networks had no
checkpoint, and Bitcoin Core 32.1 has none: a deliberate departure from it.
Validation applies the blocks below the anchor without their scripts, on
the strength of a chain that reaches it, so a chain that does not hold the
anchor is refused at its first header instead of being trusted. It changes
nothing on testnet4 and the regtests, whose anchor is the genesis block, nor
on Bitcoin Cash, whose anchors were checkpoints already. A program that only
syncs headers gets the rule too. A network made by a record update of `btc`
or `btcTest` keeps the anchor: set `anchor` to the genesis block of a chain
of its own. `validCP` now checks every pinned block at a height, not only
the first.

**Networks.** `Network` has four new fields, `chain`, `anchor`,
`utxoCommitments` and `lateRules` (`Nothing` but on `bchRegTest`), and has
lost `replaceByFee`. Code that builds a `Network` field by field, or with
its constructor, sets the four and drops the fifth; code that updates a copy of a network of the library compiles as
before. The type of `chain` is `ChainFamily` (`Bitcoin` or `BitcoinCash`):
a program that defines a `Chain` of its own imports `Haskoin` without
`hiding (Chain)`.

**Lists of children and addresses end at the last index.** `prvSubKeys`,
`pubSubKeys`, `hardSubKeys`, `deriveAddrs`, `deriveWitnessAddrs`,
`deriveCompatWitnessAddrs`, `deriveMSAddrs`, `derivePathAddrs` and
`derivePathMSAddrs` list the indices from the one given to 2^31 - 1, and
end there: they went on from index 0, giving again the keys of the first
indices. A caller that took a prefix of the list (`take`) sees no change.

**Lists of children skip an invalid child.** In those lists, a child that
BIP 32 calls invalid (the tweak is not below the order of the curve, or
gives the point at infinity, with a chance below 2^-127) is left out, and
the list goes on with the next index, as the text of BIP 32 says: "one
should proceed with the next value for i". Version 3.0.1 raised
`DerivationException` when such an element was used, as Bitcoin Core's
descriptor wallet stops at that index. `deriveMSAddrs` skipped already.

**`ProcessedBlock` has a field `level`** (`CoinsOnly`, `AllButScripts`,
`AllRules`): code that matches it with its constructor adds the field.

**Peer-to-peer messages.** `bloomRelevantUpdate` takes the network first.
`RejectCode` is a byte: the eight codes of BIP 61 are patterns, and a match on
them needs a last case. `sockToHostAddress` returns `Maybe HostAddress`.

**Protocol machines.** The types of `Haskoin.Network.Protocol` take the node
they belong to, `Core` or `Bchn`: `Machine n`, `Connection n`, `Setup n`,
`Env n`, `Input n`, `Effect n`, `Action n`, the verdicts, `Notification n`,
`ConnectionType n`, `Permission n` and `TransportVersion n`. `machine`
returns a `SomeMachine`: match `SomeMachine m`, and use `m` as before. A
constructor that only one node has can only be written for that node.
`BadPayload` takes the payload after the command. `Action n` has a new
constructor, `Hand`, for what a machine passes to the parts of a node that
span peers (`Handoff`): a match on the actions needs a case for it. The
`Options` of both machines take the services to offer (`services`), and
those of Bitcoin Cash Node a user agent (`userAgent`) and `ownTxDownload`.
Code that builds an `Options` field by field, or a `State` of a machine,
adds the new fields (`getDataRequests` and `v1PrefixMismatch` of
`BitcoinCore.State`, `lastCommonBlock` of its `BlockState`,
`getDataQueue` of `BitcoinCashNode.State`, `lastCommon` of its
`BlockState`); start from `defaultOptions` and `start`. The monad `M` of
the two machines is abstract (it was `ExceptT` over `State`, and `RWS`),
and `BitcoinCashNode.State.rejectMessage` gives a `Message`, not a
`Maybe Message`.

**Block locators of the protocol machines.** `Env` has a new field,
`locatorBelow :: BlockHash -> BlockHeight -> BlockLocator`: the entries at
or below a block of the locator of a descendant at a height, which the
machines need for the locator of headers that a step has just learned. A
caller that builds an `Env` adds it, and must answer `locatorFrom` too for
every block that the machines name (see "Fixed"). `defaultEnv` answers both
for the genesis block alone, and raises an error for any other block, where
`locatorFrom` gave a locator of the block alone. A second new field,
`ancestorOf :: BlockHash -> BlockHeight -> BlockInfo`, gives the ancestor
of a known block at a height (`GetAncestor`), for the block download and
the announcements; `defaultEnv` answers it for the genesis block alone.

**Scripts and transactions.** `SigHashFlag` has no `Enum` instance: write
`sigHashFlagValue`, `sigHashFlagOfValue` and `sigHashFlags`. `psbtFee` takes
the network first. `==`, `compare` and `hash` of a `Tx` no longer see how its
witness list is written, so the hash of a transaction is another number.

**Utilities and test helpers.** `integerToBS` takes a `Natural`. `getBits`
returns `Maybe ByteString`. `SerialBox` asks for `Serialize` and `Binary`
instances besides `Serial`.

### Added

- **Trusted transactions in both mempools.** The field `trusted` of
  `AcceptContext` (Bitcoin Core) and of `AcceptOptions` (Bitcoin Cash Node)
  admits a transaction that its source, such as the node that a store
  follows, has validated: the scripts, the standard rules and the fee rules
  are skipped, and on Bitcoin the fee rules of a replacement; the coins, the
  conflicts, the lock times, the fee and size of the entry, the cluster and
  TRUC limits and the trimming of a full pool are kept. On Bitcoin Cash its
  signature checks count as 0. Neither node has this path; the headers of
  the two `Mempool.Accept` modules say what it skips and why.
- **The mempool of Bitcoin Cash Node, `Haskoin.Validation.BitcoinCashNode.Mempool.*`.**
  A pure port of the mempool of Bitcoin Cash Node 29.2.0 and of its relay
  state, as values: the pool (`Pool`: entries, the index by fee rate,
  trimming in memory as the node counts it, expiry, the rolling minimum fee,
  removals for blocks and conflicts, block templates, `check`), acceptance
  (`acceptToMemoryPool` of `Mempool.Accept`, with the node's reject reasons
  and codes, and reorganisations), double-spend proofs (`Mempool.DoubleSpendProof`,
  `Mempool.ProofStorage`), orphan transactions (`Mempool.Orphanage`), the
  request tracker (`Mempool.TxRequest`) and the handling of `inv`, `tx`,
  `notfound` and `dsproof-beta` (`Mempool.Relay`). Tested with the node's unit
  tests and step by step against a real node. `TxError` of
  `Haskoin.Validation.BitcoinCashNode.Transaction` has six new constructors
  for the reasons of the mempool (`TxAlreadyInMempool`, `TxMempoolConflict`,
  `TxAlreadyKnown`, `TxAbsurdlyHighFee`, `TxMempoolMinFeeNotMet`,
  `TxMempoolFull`), and `RejectCode` two (`RejectDuplicate`, `RejectHighFee`).
  See `doc/validation/mempool-bitcoin-cash-node.md`.
- **The rolling Bloom filter, `Haskoin.Network.Bloom.Rolling`.** The
  `CRollingBloomFilter` of both nodes, bit for bit, as a value.
- **The mempool of Bitcoin Core 32.1,
  `Haskoin.Validation.BitcoinCore.Mempool.*`.** The cluster mempool and its
  relay rules, as values and separate imports. The pool (`Pool`, with
  `TxGraph`, `Linearize`, `FeeFrac`, `BitSet`, `Random`: ports of
  `txmempool.cpp`, `txgraph.cpp`, `cluster_linearize.h`, `util/feefrac.h`):
  entries with their indexes, removals with their reasons, the transaction
  graph in mining order, the block template (`assembleBlock`), eviction
  (`trimToSize`) and expiry, the minimum fee with its decay (`getMinFee`),
  cluster limits, and change sets that are evaluated before they are
  applied or dropped (`openChangeSet`, `chunksForRbf`, `applyChangeSet`).
  The relay rules (`Accept`, `Rbf`, `Packages`, `Truc`, `Ephemeral`,
  `Reorg`: ports of `MemPoolAccept` and the files of `policy/`):
  `acceptToMemoryPool`, `processNewPackage`, `testMempoolAccept` and
  `broadcastTransaction` judge a transaction or a package on a change set
  of the pool (conflicts, full replacement with the feerate diagram, TRUC
  transactions and sibling eviction, ephemeral dust, packages and package
  replacement), and `connectBlock`, `disconnectBlock` and
  `maybeUpdateMempoolForReorg` do what blocks do to the pool. The download
  state of relay: the orphanage, the tracker of announcements and the
  download manager with its filters of recent rejects (`Orphanage`,
  `TxRequest`, `TxDownload`). `TxError` has the refusals that need a
  mempool, and `rejectDetails` and `txStateString` give the debug message
  of the node. The verdicts, the pool after each step, the memory the node
  counts, eviction, the minimum fee and its decay, expiry and
  reorganisations are those of the node, compared with a regtest node in
  Podman; the order of a cluster that the node cannot prove best within
  its budget is a valid one that may differ, as it does between two nodes.
  The rolling Bloom filter of the recent rejects passes the `rolling_bloom`
  test of both nodes, each with its own random source and counts.
  `doc/validation/mempool-bitcoin-core.md` describes it.
- **The fuzzer reaches the limits of a block and the tokens** (tests only,
  `doc/validation/fuzzing.md`): blocks tuned to the weight, size and
  signature operation cost limits of Bitcoin and the size and signature
  check limits of Bitcoin Cash, BIP 30 and transactions of no input on
  Bitcoin, CashTokens at the edges of their rules; the library answers a
  block from the bytes the node got.
- **A differential fuzzer of validation against the nodes** (tests only,
  `doc/validation/fuzzing.md`). Transactions and blocks generated by the
  grammar of scripts, coins and blocks of each chain (signatures of every
  standard kind with changes after signing, scripts of snippets with a known
  stack shape, tokens, numbers and lock times at their edges, mutations of
  blocks) are funded on a regtest node in Podman, and the verdict and the
  reason of the library are compared with those of `testmempoolaccept` and
  of `getblocktemplate` in proposal mode. `scripts/fuzz.sh` runs any number
  of cases of a seed; the test suite runs 1,000 of each kind and chain. It
  found two differences from Bitcoin Cash Node 29.2.0, fixed in this
  release: `checkRegularTransaction` now walks the inputs as the node does
  under 120 of them, so a pair of duplicates before a null input is
  `bad-txns-inputs-duplicate`; and `acceptToMemoryPool` gives the refusals
  of `contextualCheckTransaction` for the next block as nonstandard (`64:`)
  and with no penalty, as the node does (the same fix as the audit of the
  port, below).
- **Snapshots of the coin set, `Haskoin.Validation.Snapshot`.** A reader and
  a writer of the `dumptxoutset` files of Bitcoin Core 32.1, streamed in
  constant memory. A snapshot is verified against the hashes that the node
  itself trusts (`m_assumeutxo_data`, now in
  `Haskoin.Validation.BitcoinCore.Assumeutxo`, with `hash_serialized_3`
  computed in the same pass) and against the pins of the library, and gives
  the `ChainState` to go on from. Bitcoin Cash Node has no snapshots, so the
  library has a format of its own for Bitcoin Cash, which carries the state
  of the adaptive block size limit; it is verified against the pins, or
  against values that the caller read from its own node, and the result
  says which.
- **The block and undo files of a node, `Haskoin.Validation.NodeFiles`.**
  Readers and writers of the records of `blk*.dat` and `rev*.dat` of both
  nodes, with the key of `xor.dat` of Bitcoin Core. With its undo record a
  block needs no set of coins: `blockUndoChanges` gives the coins it spends
  and makes, and `undoView` lets `processBlock` validate it, so blocks can
  be read in any order and on every core. The walk of the files and the
  reading of undo data derive from
  [haskoin-indexer](https://github.com/tzwierzbicki/haskoin-indexer).
- **The map of the chain from the files of a node,
  `Haskoin.Validation.NodeFiles.ChainMap`.** Links the blocks of the block
  files from the first block of the network (`linkBlocks`), pairs the undo
  records with the blocks by their order or by their checksum
  (`pairByOrder`, `pairByChecksum`, with a `Doubt` for two rival blocks
  whose records the files cannot tell apart), and chooses the main chain,
  by work (`bestChain`) or from the node's best block (`chainTo`), on both
  chains. A block is a row of packed arrays
  (`Haskoin.Validation.NodeFiles.BlockTable`,
  `Haskoin.Validation.NodeFiles.HashIndex`): a made-up chain of a million
  blocks in 5,883 files holds 260 bytes a block once mapped, and is mapped
  in under 4 seconds with a heap of 512 MB (`scripts/chainmap-memory.sh`).
  Ported from haskoin-indexer, with its regtest files of Bitcoin Core in
  `data/regtest`, and checked against the files of a regtest node of each
  chain with a reorganisation.
- **Hybrid validation, `processBlockHybrid`.** No script is run for a
  block buried under more than `hybridDepth` (100) blocks of the best
  valid header chain, once the tip has the minimum chain work of the
  network (as under assumevalid); every other check stays (the header
  chain, the Merkle root, every rule that runs no script, the coin flow, a
  pinned commitment). Both functions take the tip as a `BlockNode`, its
  height and its work, which must hold the block. `validationLevel` says
  which checks a block gets, and
  `ProcessedBlock` says which it got. The trade-off, and how it compares
  with assumevalid, are in `doc/validation/README.md`.
- **`firstGreaterOrEqualEither` and `lastSmallerOrEqualEither`,** the
  walks of the headers with a comparison that gives `Either e Ordering`:
  the first `Left` ends the search with that error, so a comparison of
  `mtp`, which fails on a store that lacks a block, needs no monad
  transformer. **`compactWork`** gives the work of a header from its bits.
- **`xPubKeyHash` and `pubKeyHash` are exported,** the hash that the
  addresses of an extended key and of a public key hold, and
  **`indicesFrom`**, the indices of the lists of children.
- **`UtxoDelta` combines the changes of blocks to the commitment in any
  order,** in `Haskoin.Validation.UtxoHash`, with `unionUtxoHash`, and
  `addRawCoin` and `removeRawCoin`, which hash a coin from its raw parts.

- **Validation of transactions and blocks, scripts included, on both
  chains.** `Haskoin.Validation`, a separate import, answers whether the
  node of a network would take a transaction into its mempool
  (`validateTransaction`), and connects a block to a set of coins
  (`processBlock`), as Bitcoin Core 32.1 does on the Bitcoin networks and
  Bitcoin Cash Node 29.2.0 on the Bitcoin Cash networks. A refusal carries
  the reject string of the node (`invalidTxReason`, `invalidBlockReason`).
  The code is pure: the caller hands it the coins that are spent
  (`UtxoView`) and where the chain stands (`ChainContext`, which
  `blockContext` and `transactionContext` read from the header chain), and
  keeps the coins itself, with the changes of each block, which also undo
  it. What one block leaves for the next, the state of the adaptive block
  size limit of Bitcoin Cash, is a `ChainState` that the caller carries.
  `processBlockSkipping` does not run again the scripts of transactions the
  caller has checked, and `processBlockParallel` runs them as sparks.
  Behind the entry are the modules of each node, which a program that
  follows one chain may call with every option:
  `Haskoin.Validation.BitcoinCore.{Interpreter,Transaction,Policy,Block}`
  and `Haskoin.Validation.BitcoinCashNode.{Interpreter,Transaction,Policy,
  Block,Abla}`, with an interpreter for each chain, ported from the node
  line by line, and the shared `Haskoin.Validation.{Common,Amount,Merkle}`.
  `Haskoin.Validation.UtxoMap` keeps a set of coins in memory for tests and
  small tools. The test vectors of both nodes run whole, and differential
  tests compare the verdicts with those of both nodes in Podman. See the
  README and `doc/validation/README.md`.
- **The anchor of validation.** Validation carries only the rules of today:
  Taproot on Bitcoin, the upgrade of May 2026 on Bitcoin Cash. Each
  network names the first block mined under them in its new field `anchor`,
  a height and a hash; `Haskoin.Validation.Anchor` reads it, with the state
  of the adaptive block size limit after the parent of the anchor on the
  Bitcoin Cash networks. A block below the anchor is applied to the coins
  without its scripts, on the strength of the work of the chain that leads
  to the anchor; `connectBlocks` holds the anchor as a checkpoint, so a
  chain without it is refused: a change of the header rules, under
  "Breaking changes". The anchors, and where each hash comes from, are in
  `doc/validation/README.md`.
- **The chain of a network is a field.** `Network` has a field `chain`, of
  the new type `ChainFamily` (`Bitcoin` or `BitcoinCash`), which says which
  node the network follows. The code that guessed it from `sigHashForkId`
  (the protocol machines, the Bloom filters, `opName`) asks it. The type is
  not called `Chain`, which haskoin-node and haskoin-store give to their
  chains of headers: a module that imports `Haskoin` needs no `hiding`.
- **The commitment to the coin set.** `Haskoin.Crypto.MuHash` (MuHash3072,
  as Bitcoin Core computes it) and `Haskoin.Crypto.EcMultiset` (the EC
  multiset hash of Bitcoin Cash Node) hash a set of coins in any order, a
  coin at a time, and can take a coin out again. `Haskoin.Validation.UtxoHash`
  keeps such a hash of the coin set as the node of the network does, and
  gives the 32 bytes that its `gettxoutsetinfo` prints with
  `-coinstatsindex=1`; the arithmetic of MuHash3072 is a small C kernel
  (`cbits/muhash.c`, no library), and a coin costs about 4 µs and 2 kB
  (the EC multiset hash 19 µs and 7 kB, nearly all in libsecp256k1) on the
  release build, with `insertMany` and `removeMany` taking a list in one
  call; the tests compare them with both nodes at every
  height of a regtest chain. A network pins commitments in its new field
  `utxoCommitments`, of the new type `UtxoCommitment`, so that a set of
  coins loaded from elsewhere can be checked (`anchorStateFromSnapshot`,
  `verifySnapshot`), and so that `processBlock` checks the set of a caller
  that carries its hash (`withUtxoHash`). Values are pinned on Bitcoin
  (11 heights), Bitcoin Cash (the parent of the anchor) and the two testnet4
  networks, read from one node of each chain; the testnet4 values were
  computed again from the block files by `haskoin-node-files` and agree.
  The testnet3 and regtest lists are empty. `scripts/utxo-commitments.sh`
  reads them from a node.
- **`getSendCompact` reads a `sendcmpct` message as the node of a network
  does.** It is in `Haskoin.Network.CompactBlock`, beside `getCompactBlock`
  and `getGetBlockTxn`, and `getMessage` uses it. See "Fixed" below.
- **Tests of a compact block position that wraps around 64 bits.** The
  reader of `getblocktxn` and `cmpctblock` refuses a distance so large that
  the next position comes back to a small number, as Bitcoin Core does
  ("differential value overflow"). No test had such a distance, so the check
  could be taken out with every test passing. Four tests now have one: on
  Bitcoin, on Bitcoin Cash, without a network, and for a prefilled
  transaction.

- **`decodeLegacyTx` reads a transaction in the old format, from bytes that
  hold it and nothing else.** It is in `Haskoin.Transaction.Common`, beside
  `decodeTx`. It reads a transaction with no inputs, which `decodeTx` does
  not: `decodeTx` follows the reader that Bitcoin Core has for a peer, a
  block and its mempool, and takes a zero after the version for the marker
  of BIP 144. The library writes such a transaction
  (`buildAddrTx net [] outputs`), and a program may hand one to a funder, as
  with `fundrawtransaction` of Bitcoin Core. `decodeLegacyTx` does not read
  a transaction with a witness. The PSBT decoder had the same reader by
  hand for its unsigned transaction, and now calls this function.
  `decodeTx` does not try both formats, as the decoding tools of Bitcoin
  Core do: some bytes are a whole transaction in both.
- **`arbitraryNoInputTx` makes a transaction with no inputs,** in
  `Haskoin.Util.Arbitrary.Transaction`. No other generator makes one, since
  `deserialize` does not read it back.
- **`arbitraryWitnessSpelling` writes the witness list of a transaction
  another way.** It is in `Haskoin.Util.Arbitrary.Transaction`: stacks
  beyond the inputs, the empty stacks at the end left out, or a list of
  empty stacks for a transaction without witness. The result is equal to
  the transaction given. See "Fixed" below.

- **Tests of each refusal of `applyPath`, and of a path with no start
  letter.** The test of the refusals only asked for an error, and each of
  its three paths had a hardened step. So `applyPath` could derive a public
  key for a path that starts with `m`, which asks for a private key, with
  every test passing. Each path now has the reason that `applyPath` gives,
  and the list has a private path without a hardened step. No test ran a
  path without `m` or `M`, which takes the kind of the key it is given: six
  cases now do, on the keys of BIP 32 test vectors 1 and 2 and from a key
  below the master key, whose text holds its depth. No code changed.
- **Tests at the bounds of the helpers of `Haskoin.Util`.** Three bounds
  could move with every test passing. `getMaybe` could read any tag byte but
  0x00 as `Just`: the one test of a wrong tag had no byte after it, so the
  reader failed for want of input. `putInteger` could write -2^31 in the wide
  form, which `getInteger` refuses. `convertBits` had no test on either side
  of its limit of 64 bits for the two widths together, and `getBits` none
  that asks for every bit of its input. Each has a test now, and a property
  holds `putInteger` to the bytes that the `Integer` instance of cereal
  writes. `putInteger`, `putMaybe` and `getMaybe` had no documentation and
  have it.

- **Tests of the sighash type that `finalizePsbt` asks of every partial
  signature.** The finalizer leaves an input as it is when one of its
  partial signatures is not of the type the input names, or of
  `SIGHASH_ALL` when it names none, as BIP 174 and Bitcoin Core have it.
  That check could be taken out for partial signatures with every test
  passing: where a test had a partial signature of a wrong type, the
  signature did not verify either, or the input asked for the type 0,
  which has a rule of its own. The check alone stops two cases, and each has a
  test now. A signature of another type under a key that the coin does not
  name, which the finalizer never verifies. And the signature of the coin
  with its last byte changed: the finalizer verifies a signature against
  the digest of the type of the input, so that one still verifies, and a
  node, which reads the type in the last byte, refuses it. No code changed.
- **Tests of every field of a block node that is written and read.** Two
  nodes with the same header are equal, so the identity tests of
  `BlockNode` and of `HeaderMemory` compared 80 bytes of a node: a reader
  that gave back another height, another chain work or another skip hash
  passed them. Three tests now compare the four fields: a node from its
  bytes with the readers of `Serial`, of cereal and of binary, a node from
  its text, and the best node of a store from the text of the store. No
  code changed.
- **`testInstancesAgree` tests that the cereal and the binary instance of
  a type are its `Serial` instance.** It is in
  `Haskoin.Util.Arbitrary.Util`, beside `testSerial`, and `testIdentity`
  runs it for every `SerialBox`. See "Changed" below.
- **`GetBlocks` has a `Binary` instance.** It was the one type of the
  library with a `Serialize` instance and no `Binary` instance.
- **The address manager of the nodes, `Haskoin.Network.AddrMan`.** A pure
  port of `addrman.cpp` of Bitcoin Core 32.1 and of Bitcoin Cash Node
  29.2.0, chosen by the `ChainFamily`: the new and tried tables and their
  keyed bucket hashes, `add`, `good` with test before evict, `attempt`,
  `connected`, `setServices`, `select` (with the new-only and network
  options), `selectTriedCollision`, `resolveCollisions`, `getAddr`, the
  terrible-address rules and the consistency check. The manager is a value
  with its generator in it, a port of `FastRandomContext` of each node
  (`Haskoin.Network.AddrMan.Random`), so that the unit tests of both nodes
  run whole with their exact expectations. Beside it:
  `Haskoin.Network.AddrMan.Address` (the network classes, routability and
  reachability, the BIP 155 forms, Tor v3, I2P and CJDNS names and the disk
  form of `CAddress`), `Haskoin.Network.AddrMan.NetGroup` and
  `Haskoin.Network.AddrMan.Asmap` (groups, with an asmap or without),
  `Haskoin.Network.AddrMan.PeersDat` (`peers.dat` in the formats of each
  node, read and written, and `anchors.dat`), and
  `Haskoin.Network.AddrMan.Outbound` (the choice of the next outbound
  connection of `ThreadOpenConnections`, the `getaddr` cache and the timing
  of the DNS seeds). Tested against regtest nodes in Podman: Bitcoin Core
  places every address in the bucket and place of the library, and each
  node loads a `peers.dat` that the library wrote, and writes one the
  library loads. The test helpers `copyToNode` and `execNode` start a second
  node in the container of the first.
- **The invariants of the interpreters are in their types, or tested as
  properties.** The limit of a script number is a `NumSize`
  (Bitcoin Core: 4 or 5 bytes) or a `NumberSize` (Bitcoin Cash: 5, 8 or
  10,000 bytes), not an `Int`; `numToInt` returns an `Int32`; the count of
  bytes in an `OpResult` of `readOp` is at least one by construction (its
  constructors are hidden, `OpEnd`, `OpBad` and `OpNext` are patterns); the
  levels of a merkle tree are `NonEmpty` (`merkleLevelUp`). What no type
  says is a QuickCheck property of `InvariantSpec`. See "Invariants" in
  `doc/validation/README.md`.
- **An audit of the rules of Bitcoin beside Bitcoin Core 32.1, and its
  tests.** `doc/validation/audit-bitcoin-core.md` is its record: the C++ of
  the node read beside the port, check by check (330 of them), and every
  area run against a regtest node. It found no transaction and no block
  that the two judge differently. Its tests stay: `AuditScriptSpec` spends
  random scripts in eleven kinds of output and compares both reject strings
  with the node, and `AuditSpec` has each limit of a transaction and of a
  block at and above it, the witness commitment in every form, bytes
  changed at random in the place of a transaction, the count of signature
  operations of random scripts, and models of the script numbers and of
  the reader of opcodes. One cost came out of it: the interpreter counted
  the alternate stack after every opcode, a thousand steps each for a
  tapscript that fills it, and now keeps its size.
- **An audit of the rules of Bitcoin Cash beside Bitcoin Cash Node 29.2.0,
  and its tests** (`doc/validation/audit-bitcoin-cash-node.md`), by reading
  and against a real node. It found three differences, all fixed. A
  transaction with a witness is refused as the node refuses its bytes:
  Bitcoin Cash has no witness, and the bytes that Bitcoin reads as such a
  transaction are, to its nodes, a transaction with no input; `txId` hashes
  all its bytes, `txSize` counts them, `isCoinbase` is false for it, and
  `checkRegularTransaction` gives `TxInputsEmpty` (`bad-txns-vin-empty`). A
  lock time that has not passed, a size under 65 bytes and a version other
  than 1 and 2 come out of `checkMempoolRules` and `acceptToMemoryPool` as
  `TxRelayNonFinal`, `TxRelayUndersize` and `TxRelayVersion`: the same reject
  strings, with `RejectNonstandard` and a `dosScore` of 0; blocks give
  `TxNonFinal`, `TxUndersize` and `TxVersion`. The third, the rules that
  regtest starts late, is the next entry. New tests:
  `data/bchn_audit_verdicts.json`, the verdicts of the node on 1,541
  transactions and blocks, with `BitcoinCashNode.AuditSpec` (the library
  against them, and properties) and `BitcoinCashNode.AuditNodeSpec` (the
  node against them, in Podman).
- **The regtest of Bitcoin Cash starts some rules late, as the node does.**
  `LateRules` and the field `lateRules` of `Network` (in
  `Haskoin.Network.Data`) give the heights at which Bitcoin Cash Node 29.2.0
  starts a rule of today above the anchor: `Just` on `bchRegTest` only (BIP
  68, BIP 113 and `OP_CHECKSEQUENCEVERIFY` from 576,
  `OP_CHECKLOCKTIMEVERIFY` from 1351, the DER flag from 1251, the coinbase
  height from 100,000,000, BIP 30 on every block). In
  `Haskoin.Validation.BitcoinCashNode.Block`: `blockFlagsAt`, `csvActive`,
  `cltvActive`, `coinbaseHeightRequired`, `bip30Checked`, the error
  `BlockBip30` (`bad-txns-BIP30`), the field `flags` of `BlockResult`, and
  `contextualCheckBlock` takes the `Network`. Bitcoin Core 32.1 starts every
  rule at height 0 or 1 on regtest: nothing changes for `btcRegTest`. Tested
  by `BitcoinCashNode.RegtestHeightsSpec`, each rule below, at and above its
  height against the node in Podman.
- **`haskoin-node-files`, a tool that checks the readers of node files
  against a real node.** Behind the cabal flag `tools`, off by default, so
  that users of the library never build it. `map` builds the map of the
  chain of a node's `blocks` folder; `hash` hashes the change to the coin
  set of a range of heights from the undo records, on several threads, and
  prints the commitment to compare with `gettxoutsetinfo`. Its logic is in
  `tools/lib`, which the test suite runs on `data/regtest`. It was run on
  the main networks of both chains: see "Checked against mainnet" in
  `doc/validation/README.md`.
- **The encrypted transport of BIP 324, `Haskoin.Network.Transport`.** A
  pure machine translated from `V2Transport` and `BIP324Cipher` of Bitcoin
  Core 32.1, in both roles: the key exchange with ElligatorSwift, the
  garbage and its terminator, the version packet, decoys, encrypted lengths,
  the one-byte message types with the twelve-byte commands beside them, the
  detection of a peer of the first transport and the fallback to it,
  rekeying every 224 packets, every limit and failure of the node, and the
  session id. Bytes, messages and the time go in (`receiveBytes`,
  `sendMessage`, `sendDecoy`, `tick`); bytes, messages and errors come out
  (`Output`). `decodePacket` and `transportFrameError` give a protocol
  machine what it takes. `Haskoin.Network.Transport.Cipher` is the packet
  cipher and `Haskoin.Crypto.ChaCha20Poly1305` the ciphers it builds on
  (ChaCha20 and the AEAD of RFC 8439 from crypton, `FSChaCha20`,
  `FSChaCha20Poly1305`, HKDF-SHA256-L32). All three are separate imports.
  Tested with every vector of BIP 324, the vectors of `crypto_tests.cpp`, the
  scenarios of `bip324_tests.cpp` and `net_tests.cpp`, properties, and
  against Bitcoin Core 32.1 in Podman in both roles. Bitcoin Cash Node
  29.2.0 has no such transport. See `doc/protocol/bip324.md`.
- **`messagePayload` and `decodePayload`** in `Haskoin.Network.Message`: the
  command and payload of a message without the header of the first
  transport, and back, as BIP 324 carries them. `putMessage` is written with
  the first, and `getMessage` reads the payload as the second does.
- **Tests of what the generators make.** The properties of every spec draw
  their cases from `Haskoin.Util.Arbitrary`, and they pass as well on a
  generator that never makes a kind of value: with no witness in any
  generated transaction, the whole suite passed. The new spec
  `test/Haskoin/Util/ArbitrarySpec.hs` states which kinds each of the main
  generators makes, and asks for a share of each with `checkCoverage` of
  QuickCheck, which runs as many cases as it needs to be sure of it: the
  kinds of output, of input and of address of Bitcoin and of Bitcoin Cash,
  a witness in the transactions and blocks that may have one and in no
  other, the other ways of writing a witness list, and every command of
  `arbitraryMessage`. A generator that stops making a kind now fails a
  test. The spec found one such gap, fixed below.
- **`arbitraryTaprootOutput` makes a Taproot output,** in
  `Haskoin.Util.Arbitrary.Script`, and `arbitraryScriptOutput` draws from
  it on a network with SegWit. A Taproot output is a witness program of
  version 1 with 32 bytes and has no constructor of its own, so it came
  only from `arbitraryWitOutput`, which draws one program in 624 of that
  form: one output in about 5,000. The properties on outputs, and the
  outputs of every generated transaction, almost never had one. On Bitcoin
  one output in nine is now a Taproot output.
- **Tests of the direct reader and writer, and `encodeShortDirect`.** Four
  parts of `Haskoin.Util.Direct` could change with every test passing, and
  each has a test now. Inside `getDirect`, `isEmpty` and `remaining` answer
  for the whole input, and only cereal knows whether more input follows the
  piece at hand. Cereal knows it for a lazy input, and no test read one. No
  serializer of the library binds a value, so no test ran `>>=`, `<*>` or
  `fmap` of the two monads that write, and a fault there makes the buffer of
  `encodeDirect` too short. `getByteString` copies its bytes, so that a
  script kept from a block does not keep the whole block in memory: no test
  looked. A test now checks it in `decodeTx`, `decodeSerial` and `decode` of
  cereal. The rewrite rules of `putShortBytes` fire only in an optimised
  build, so a build without optimisation never ran the code that writes
  every hash of an optimised build: the new `encodeShortDirect` runs that
  code in any build, for the tests. No byte that the library writes or reads
  changed.
- **Tests of the lengths that a WIF, a mini key and a Schnorr signature of
  Bitcoin Cash must have.** Each of these checks could be taken out or
  widened with every test passing. `fromWif` refuses a payload of 31 or 34
  bytes, and no test had one. On the networks of the library the length of
  the text refuses a payload of 34 bytes first, so a test also reads one on a
  network whose prefix of a secret key is 00. `fromMiniKey` reads 22 and 30
  characters, the two lengths of the Bitcoin wiki, and a test now gives it
  26, 29 and 31. `verifyCashSchnorr` takes 64 bytes, and a test now gives it
  63 and 65 bytes that hold the numbers of a valid signature. The property
  "WIF binary identity" is gone: it tested the binary form of a private key,
  which `testSerial` already tests, and no WIF.
- **Tests of the normal form of a mnemonic sentence, of the last bit of its
  checksum, and of a passphrase that starts with combining characters.** A
  sentence in fullwidth letters with ideographic spaces, as a Japanese or
  Chinese input method types it, gives the seed of the first vector of
  BIP-39. For each length of sentence, a sentence whose checksum is wrong in
  its last bit only is refused. A passphrase of 30 combining characters with
  nothing before them gives its seed, and 31 are refused. Each of these rules
  could be taken out with every test passing.
- **Tests of the bytes that `scriptToAddressBS` reads, of the order of the
  leaves of a Taproot tree, and the vectors that the specs had left out.**
  `scriptToAddressBS` reads P2PKH, P2SH, P2WPKH and P2WSH by their bytes
  before it parses a script. Only a property that changes one random byte
  tested those checks: it changed byte 23 of P2PKH in about one case of 300,
  so the suite passed most of the time with that check taken out. Fixed
  tests now change each byte of the four templates in turn, and add or take
  off a byte, and expect no address. `tapTreeFromLeaves` puts the older of
  two nodes on the left, as Bitcoin Core does; its tests compared the
  commitments of the trees, which sort the two children of a branch, and now
  compare the trees. The specs now hold every vector of BIP 173 and BIP 350
  (five strings were missing) and of the Base58 file of Bitcoin Core (seven
  were missing). The 67 addresses of the token types file of Bitcoin Cash
  Node are in `data/cashaddr_token_types.json`, and each is read and written
  back; the vectors of the CashAddr specification are written back too,
  where they were only read.

### Changed
- Every export has Haddock (each opcode of the Bitcoin Cash interpreter, the
  PSBT field setters, the serialization helpers, the generators), and the
  documentation check of `haskell-dev docs` finds no problem: the list of
  known problems, `known-doc-problems.txt`, is empty.

- **The library builds with `-Wall` and four more warning flags, with no
  warning.** The flags are `-Wall -Wcompat -Wincomplete-uni-patterns
  -Wincomplete-record-updates -Wredundant-constraints`, for the library, the
  tests and the benchmarks. Unused imports, shadowed names and incomplete
  patterns are gone.
- **Most functions that raised an error out of pure code give an error
  value.** A partial function (`head`, `!!`, `last`, `fromJust`, `error`)
  stopped a program far from the input that caused it, and nothing in its
  type said so. The library no longer calls them on input it does not
  control, and the types say where an answer may be missing:
  - the header chain, on a store that lacks a block of the chain, and the
    difficulty rules, on a network made by hand (see "Breaking changes");
    `encodeCompact` for a number of more than 255 bytes; `mineBlock` and
    `appendBlocks` when no nonce meets the target;
  - every derivation of an extended key, and `makeXPrvKey` for a seed of a
    wrong length;
  - the JSON of an address with no text on the network, now
    `addrToJSON` and `addrToEncoding`;
  - `sockToHostAddress` for a socket that is neither IPv4 nor IPv6, such as
    a Unix socket; `inetHostAddress` and `inet6HostAddress` build a host
    address without one;
  - `getBits` for bytes that do not hold the bits asked for, and
    `integerToBS`, which takes a `Natural` and so has no negative number to
    refuse;
  - the flags of a hash type, whose `Enum` instance raised errors in
    `toEnum`, `succ` and `pred`: `sigHashFlagValue`, `sigHashFlagOfValue`
    and `sigHashFlags` take its place.

  The readers of signatures, control blocks, PSBT keys, token prefixes and
  word lists, the protocol machines, the Merkle trees and the generators of
  `Haskoin.Util.Arbitrary` take their input apart without partial functions
  too, with the answers they gave. The `IsString` instances of hashes,
  paths, keys and commitments still raise an error on a bad literal, as the
  README says, and so do the writer of a push of data too long for any
  script and the writer of a compact block whose short ids do not fit six
  bytes or whose positions do not increase.
- **No silent default where a check or a constant guarantees the answer.**
  Where the rewrites above replaced a partial function by a default value
  that a check earlier in the function never lets through (a zero byte past
  the end, an empty list, `Nothing`, the null address), a later change that
  dropped the check would have given a wrong answer without a sign. Each
  such place now reads the value from the check itself (`HostAddress` holds
  its 18 bytes as two words and a port; the fee buckets and the CashAddr
  hash sizes are `NonEmpty`; the DER checks of PSBT and the interpreter read
  their bytes in `Maybe`; `getblocktxn`, `mergeTxInput`, `setInputSequence`
  and `SIGHASH_ANYONECANPAY` take the input or transaction that the check of
  the index found), or gives `Maybe` or `Either` (`txChecker`,
  `legacySigHash` and `witnessV0SigHash` of the Bitcoin Core interpreter,
  for an index with no input, where the node asserts; `getAncestorEither`;
  the score of `recursiveProofSearch` without a view), or raises an error
  that names the invariant: the hex constants of the genesis coinbases and
  of the final alert, the source of the fixed seeds, `getAncestor` for a
  store that lacks a block, a Bloom bit past the filter, a CashAddr group
  above 31, a negative number in `verifyCashSchnorr`, an opcode that writes
  no byte, `itemPoint` after 2^64 trials, an accepted transaction without
  an entry id on Bitcoin Cash Node (the node asserts), and the generators
  of `Haskoin.Util.Arbitrary`, which no longer switch to another kind of
  address or an empty permutation (`permutationAt`). `indicesToBS`
  refuses a negative index. The cluster graph of the Bitcoin Core mempool
  (`Linearize`, `TxGraph`) reads its vectors and maps with an error that
  names the invariant, where -1, 0 or an empty set stood in, and masks an
  index only in its two rings; the readers of the node files
  (`headerBytesAt`, `hashBytesAt`, `hashAt`, `heightOf`) raise an error for
  a row out of the table, where they gave empty bytes or "no row"; the
  Bitcoin Cash Node `evalScript` fails with `ErrUnknown` for an index with
  no input; the Bitcoin Cash Node pool raises an error for a link to an
  entry it does not hold, where it dropped it. Defaults that the reference
  node has too stay, with the function of the node named beside them: the
  hash type 0 of an empty signature (`GetHashType`), and no data carrier
  bytes when no limit is set.
- **The types of the protocol machines name their node.** The verdicts,
  notifications, actions, connection types, permissions and transports that
  only one reference node has are typed for that node, by a parameter of
  kind `Node` (`Core` or `Bchn`) on the types of
  `Haskoin.Network.Protocol.Types`. Each machine takes the `Env`, `Input`
  and `Setup` of its node and gives `Effect`s of its node. The machines used
  to handle constructors that their node has no counterpart of, with an
  answer made up for the purpose: ban scores on Bitcoin Cash Node for
  verdicts that only Bitcoin Core gives, a score on Bitcoin Core for
  `BlockRejected` and `TxRejected`, `HeadersLowWork` taken as accepted on
  Bitcoin Cash Node. Those cases can no longer be written. `machine` gives a
  `SomeMachine`, which holds a `Machine Core` or a `Machine Bchn`.
- **The field `replaceByFee` of `Network` is gone.** Nothing in the library
  read it, and neither reference node has such a parameter of the chain:
  Bitcoin Core replaces a transaction of its mempool by rules of the mempool,
  which are outside this library, and Bitcoin Cash Node does not replace.
- **The index of a derivation path step is a `PathIndex`, which cannot be
  out of range, and the path builders cannot fail.** `PathIndex`, in
  `Haskoin.Crypto.Keys.Extended`, holds 0 to 2^31 - 1, the index of a step
  without its hard bit; its constructor is not exported. The path builders
  `(:|)` and `(:/)` took a `KeyIndex` (`Word32`) and threw
  `DerivationException` for 2^31 or more, so an index that came from outside
  could stop a program far from where it came in, and a hardened index
  written with its hard bit (`0x8000002c` for `44'`) did not compile into an
  error. They are now plain constructors that take a `PathIndex`. A constant
  is written with `idx`, whose index is a type-level number given as a
  required type argument, and the compiler refuses one of 2^31 or more:

  ```haskell
  Deriv :| idx 84 :| idx 0 :| idx 0 :: HardPath
  -- idx 2147483648 does not compile:
  --   Cannot satisfy: 2147483648 <= 2147483647
  ```

  A number known at run time goes through `pathIndex :: Word32 -> Maybe
  PathIndex`, and `fromPathIndex` gives it back. `splitKeyIndex` splits a
  child number with its hard bit, such as the field `index` of an extended
  key, and `hardKeyIndex` joins it again. `PathIndex` has no `Num` instance
  on purpose: a bare literal of such a type goes through `fromInteger` at
  run time, where an index out of range must throw or wrap around, and a
  wrapped index silently names another key. It has no `Enum` instance
  either. `Show` writes `idx 44`, and `Read` reads it back.

  `KeyIndex` stays, for a whole child number with the hard bit: the field
  `index` of `XPrvKey` and `XPubKey`, their binary form, `pathToList` and
  `listToPath`. The texts, JSON and binary forms of the path types,
  `ParsedPath` and `Bip32PathIndex` are as before.

  The types that changed, `KeyIndex` before:

  ```haskell
  (:|) :: HardOrAny t => DerivPathI t -> PathIndex -> DerivPathI t
  (:/) :: AnyOrSoft t => DerivPathI t -> PathIndex -> DerivPathI t
  data Bip32PathIndex = Bip32HardIndex PathIndex | Bip32SoftIndex PathIndex
  prvSubKey, hardSubKey :: XPrvKey -> PathIndex -> Either String XPrvKey
  pubSubKey :: XPubKey -> PathIndex -> Either String XPubKey
  prvSubKeys, hardSubKeys :: XPrvKey -> PathIndex -> Either String [(XPrvKey, PathIndex)]
  pubSubKeys :: XPubKey -> PathIndex -> Either String [(XPubKey, PathIndex)]
  xPrvChild :: XPrvKey -> PathIndex
  xPubChild :: XPubKey -> PathIndex
  cycleIndex :: PathIndex -> [PathIndex]
  deriveAddr, deriveWitnessAddr :: XPubKey -> PathIndex -> Either String (Address, PubKey)
  deriveCompatWitnessAddr :: Network -> XPubKey -> PathIndex -> Either String (Address, PubKey)
  deriveAddrs, deriveWitnessAddrs :: XPubKey -> PathIndex -> Either String [(Address, PubKey, PathIndex)]
  deriveCompatWitnessAddrs ::
    Network -> XPubKey -> PathIndex -> Either String [(Address, PubKey, PathIndex)]
  deriveMSAddr :: [XPubKey] -> Int -> PathIndex -> Either String (Address, RedeemScript)
  deriveMSAddrs :: [XPubKey] -> Int -> PathIndex -> Either String [(Address, RedeemScript, PathIndex)]
  derivePathAddr :: XPubKey -> SoftPath -> PathIndex -> Either String (Address, PubKey)
  derivePathAddrs :: XPubKey -> SoftPath -> PathIndex -> Either String [(Address, PubKey, PathIndex)]
  derivePathMSAddr :: [XPubKey] -> SoftPath -> Int -> PathIndex -> Either String (Address, RedeemScript)
  derivePathMSAddrs ::
    [XPubKey] -> SoftPath -> Int -> PathIndex -> Either String [(Address, RedeemScript, PathIndex)]
  ```

  The derivations give `Left` for a parent at depth 255, which has no
  child, and for the child that BIP 32 calls invalid, which a list leaves
  out, as BIP 32 asks; an index out of range is no longer one of their
  errors, since it cannot be written. `cycleIndex` always has its list.
  `DerivationException` is gone, since nothing throws it. The generator
  `arbitraryPathIndex` is new in `Haskoin.Util.Arbitrary.Keys`.

  Required type arguments came with GHC 9.10, so the lower bound of `base`
  is 4.20. A caller needs no language extension to write `idx 44`.

- **`Hash512`, `Hash256` and `Hash160` have no field `get`: `h.get` still
  gives the bytes, and a record update of them no longer compiles.** The
  constructors are hidden so that a hash always has the length of its type,
  but the field was exported, and a record update such as
  `hash {get = bytes}` replaced the bytes without any check. A `Hash256` of
  three bytes made that way is written as three bytes in a transaction or a
  message. `get` is now served by an instance of `HasField`, so `h.get` and
  `(.get)` read the bytes as before. Only an update, or an import list that
  names `Hash256 (get)`, has to change: import `Hash256` alone. `CheckSum32`
  keeps its field, since every `Word32` is a checksum.

- **The nested SegWit address functions take the network, and give no address
  on a network without SegWit.** A nested SegWit address (P2SH-P2WPKH or
  P2SH-P2WSH) is an ordinary pay-to-script-hash address. The functions that
  make one took no network, so the address had a valid text on Bitcoin Cash
  too, and a wallet could show it to a payer there. Bitcoin Cash has no
  witness, and only a witness holds the signature that protects such coins.
  Since May 2019 a block of Bitcoin Cash may spend them with the witness
  program alone as the input script, without any signature, and nodes do not
  relay that spend. So any miner can take the coins, and the owner cannot
  spend them without a miner. Bitcoin Cash Node 29.2.0 on regtest refused
  such a spend in its mempool and accepted the block that held it. The
  functions now take the network as their first argument and refuse where
  `segWit` is false. On a network with SegWit they give the addresses they
  gave before.

  The types now:

  ```haskell
  p2shP2wpkhAddr :: Network -> Hash160 -> Maybe Address
  pubKeyCompatWitnessAddr :: Network -> PublicKey -> Maybe Address
  payToNestedScriptAddress :: Network -> ScriptOutput -> Either String Address
  xPubCompatWitnessAddr :: Network -> XPubKey -> Maybe Address
  deriveCompatWitnessAddr :: Network -> XPubKey -> PathIndex -> Either String (Address, PubKey)
  deriveCompatWitnessAddrs ::
    Network -> XPubKey -> PathIndex -> Either String [(Address, PubKey, PathIndex)]
  ```

  Before, none took the network. `p2shP2wpkhAddr` and `xPubCompatWitnessAddr`
  returned an `Address`, `deriveCompatWitnessAddr` a pair and
  `deriveCompatWitnessAddrs` a list, without `Maybe` or `Either`.
  `pubKeyCompatWitnessAddr` and `payToNestedScriptAddress` keep their result
  types.

  To migrate, pass the network, and handle `Nothing` or `Left` as "this
  network has no such address". `deriveCompatWitnessAddrs` gives `Left`
  and not an empty list there, so that a caller cannot take it for a wallet
  without addresses. The native SegWit functions (`pubKeyWitnessAddr`,
  `xPubWitnessAddr`, `payToWitnessScriptAddress` and the others) keep their
  types: their address has no text on a network without SegWit, so it cannot
  be shown to a payer there.
- **The difficulty rules of Bitcoin Cash answer `Left` where they threw an
  exception.** `connectBlock` and `connectBlocks` promise `Either String`,
  and they work out the difficulty of a header before they check its proof
  of work. On a `Network` made by hand, a header from a peer could make them
  throw in five places: the EDA for a parent below height 6, which has no
  sixth block below it; the DAA for a parent below the retarget interval;
  the DAA for a parent below height 147 on a network with a shorter
  interval, in two places; and a division by zero in the DAA, when the work
  of its window rounds down to zero, as with blocks at the limit of regtest.
  Bitcoin Cash Node stops on an assertion or on a division by zero in the
  same places. None of the eight networks of the library reaches them: their
  heights and their limits keep every header away. The two functions now
  refuse such a header with the reason, as for any other header they do not
  accept.

  The types now:

  ```haskell
  nextWorkRequired ::
    (BlockHeaders m) => Network -> BlockNode -> BlockHeader -> m (Either String Word32)
  nextWorkRequiredWith ::
    (BlockHeaders m) =>
    Network -> Maybe BlockNode -> BlockNode -> BlockHeader -> m (Either String Word32)
  nextEdaWorkRequired ::
    (BlockHeaders m) => Network -> BlockNode -> BlockHeader -> m (Either String Word32)
  nextDaaWorkRequired ::
    (BlockHeaders m) => Network -> BlockNode -> BlockHeader -> m (Either String Word32)
  getSuitableBlock :: (BlockHeaders m) => BlockNode -> m (Either String BlockNode)
  computeTarget :: Network -> BlockNode -> BlockNode -> Either String Integer
  ```

  Before, each gave its result without `Either`. To migrate, handle `Left`
  as "this chain has no required work for that header". On the eight
  networks of the library the result is always `Right`, with the value it
  had. `connectBlock` and `connectBlocks` keep their types. The new
  `daaFirstParent` gives
  the lowest height of a parent for which the DAA has an answer.
- **The memory header store keeps every header: its map is keyed by the
  whole block hash.** `HeaderMemory`, the store behind the `BlockHeaders`
  instance over a `HeaderMemory`, kept its nodes in a map keyed by eight
  bytes of the block hash. A header whose hash had the same eight bytes as a
  stored one took its place in the map. The first header was then gone:
  `getBlockHeader` gave `Nothing` for it, and `connectBlock` or `getAncestor`
  threw an exception for a block above it (`BUG: All non-genesis blocks
  should have a parent`, `Could not get previous walk skip`). The eight
  bytes are at the end of the hash that proof of work leaves free, so a peer
  can make such a pair where proof of work is cheap, as on a test network:
  about 2^32 headers to try, each with its proof of work. On regtest, eight
  threads of one computer found the pair of the tests in two minutes, among
  4.7 billion headers.

  The map is now keyed by the whole hash, as the block index of Bitcoin
  Core:

  ```haskell
  type BlockMap = HashMap BlockHash ShortByteString
  ```

  Before, the key was `ShortBlockHash`, a `Word64`. `ShortBlockHash` and
  `shortBlockHash` are removed: nothing else used them, and an index of
  blocks keyed by them has the same fault. A program that uses the store
  through `initialChain` and the `BlockHeaders` functions needs no change.
  One that reads the field `blocks` or `genesisMap` finds a node under its
  `BlockHash`. The text that `show` gives for a `HeaderMemory` has the new
  keys, so `read` does not take a text of an earlier version.

  The cost is memory: a header takes 48 bytes more, 276 bytes in place of
  228 on a chain of 200,000 regtest headers, and 292 with the chain work of
  a main network. The time does not grow: on the release build, 400,000
  lookups took 0.71 s where they took 0.76 s, and adding 400,000 headers
  1.8 s where it took 2.0 s.

- **`bloomRelevantUpdate` takes the network, and the new
  `bloomRelevantBlock` matches the transactions of a block.** The function
  that tests a transaction against the Bloom filter of a peer followed
  Bitcoin Core on every network. Bitcoin Cash Node does not match as Bitcoin
  Core does, in three places, each seen on a regtest chain of Bitcoin Cash
  Node 29.2.0:

  - A block of Bitcoin Cash holds its transactions in the order of their
    ids, so a transaction may stand before the one it spends. The node reads
    the outputs of the whole block first, which update the filter, and the
    inputs after. A fold of `bloomRelevantUpdate` over the block tested such
    a transaction before the output it spends was in the filter, and missed
    it: in a block `B D C A`, where `B`, `C` and `D` spend `A`, the node
    matched all four for a key that `A` pays to, and the fold matched `C`
    and `A`. A light client then did not hear of a spend of its own coin.
  - An output may carry tokens in front of its locking script. The node
    matches the locking script alone. The library scanned the whole field
    as a script, so a payment to a key or to its hash that carried tokens
    did not match, and its outpoint was not followed.
  - With `BloomUpdateP2PubKeyOnly`, the node inserts the outpoint of a bare
    multisig of at most 16 keys, each a direct push. The library took the
    multisig of Bitcoin Core there: up to 20 keys, pushed in any way.

  The types now:

  ```haskell
  bloomRelevantUpdate :: Network -> BloomFilter -> Tx -> Maybe BloomFilter
  bloomRelevantBlock :: Network -> BloomFilter -> [Tx] -> ([Bool], BloomFilter)
  ```

  Before, `bloomRelevantUpdate` took no network. To migrate, pass the
  network. Nothing changes on a Bitcoin network. For the transactions of a
  block, call `bloomRelevantBlock` in place of a fold: it gives one flag for
  each transaction, in the order of the block, and the filter as the block
  left it. On Bitcoin it tests each transaction once, in order, as Bitcoin
  Core. On a network with a fork id it makes the two passes of Bitcoin Cash
  Node. Its time grows with the size of the block.

- **`RejectCode` holds any byte, and the eight codes of BIP 61 are
  patterns.** The type was a closed list of eight constructors, so
  `getMessage` failed for a `reject` with any other code: 248 of the 256
  bytes. BIP 61 defines the code as a byte in three ranges, and Bitcoin Cash
  Node reads any byte and never punishes the sender of a `reject`. A program
  that drops a peer whose message does not parse, as haskoin-node does, lost
  the peer, and with it the reason why its transaction was refused. No
  reference node sends such a code today.

  The type now:

  ```haskell
  newtype RejectCode = RejectCode {get :: Word8}

  pattern RejectMalformed :: RejectCode -- 0x01
  pattern RejectInvalid :: RejectCode -- 0x10
  pattern RejectObsolete :: RejectCode -- 0x11
  pattern RejectDuplicate :: RejectCode -- 0x12
  pattern RejectNonStandard :: RejectCode -- 0x40
  pattern RejectDust :: RejectCode -- 0x41
  pattern RejectInsufficientFee :: RejectCode -- 0x42
  pattern RejectCheckpoint :: RejectCode -- 0x43
  ```

  One byte has one value: `RejectCode 0x41` is `RejectDust`. The eight names
  build and match as before, they are shown as before, and they come with
  `RejectCode (..)` in an import. To migrate, give a match on the names a
  last case for the other bytes: the compiler no longer knows the list as
  complete, so it does not warn when a case is missing. Another code is
  shown as `RejectCode 68`, and `Read` takes both forms.

- **`BadPayload` carries the bytes of the payload, and the Bitcoin Core
  machine reads a refused `sendcmpct` from them.** `BadPayload` is the input
  of a protocol machine for a message whose payload the parser refused. It
  held the command name only, so a machine could not tell why the parse
  failed, and Bitcoin Core does not treat every such message alike. For a
  `sendcmpct` it reads both fields, then discourages and disconnects the
  peer for an announce byte above 1, where it only drops a payload that is
  cut short. The machine dropped both. Its rule for the byte was reached
  only by a hand-made `MOther "sendcmpct"`, which `getMessage` never gives.

  The constructor now:

  ```haskell
  BadPayload !ByteString !ByteString -- the command, then the payload
  ```

  To migrate, pass the payload bytes of the message that did not parse as
  the second field. The Bitcoin Core machine then gives the answer of the
  node for a `sendcmpct`: nothing before the `version` of the peer,
  misbehaviour for an announce byte above 1, a drop for a short payload. A
  `MOther "sendcmpct"` is now an unknown message, as any `MOther`. The
  Bitcoin Cash Node machine does not read the bytes: its node reads every
  `sendcmpct` that has its nine bytes.

- **`psbtFee` takes the network, and gives a fee only for a transaction
  that can exist.** It is the fee that a wallet shows a user who is asked to
  sign. It gave one in two cases where no transaction pays it.

  ```haskell
  psbtFee :: Network -> Psbt -> Either String Word64
  ```

  Before, it took the PSBT alone. To migrate, pass the network.

  - *Coins that hold more than there is.* The amounts of the coins were
    added without a limit and the result cut to 64 bits. Two coins of 2^63
    satoshi with outputs that pay nothing gave a fee of 0, and one coin of
    21,000,001 BTC gave a fee of that amount. A node refuses a transaction
    that spends more than 21,000,000 BTC, and `decodepsbt` of Bitcoin Core
    shows no fee for such a PSBT. `psbtFee` now gives `Left` when the coins
    together hold more than the `maxSatoshi` of the network, which is why
    it takes the network. So its result is never above `maxSatoshi`.
  - *A coin spent by two inputs.* The coin was counted for each input: one
    coin of 1000 satoshi, spent twice, with an output of 900, gave a fee of
    1100. A node refuses such a transaction. `psbtFee` now gives `Left`
    and names the two inputs. Here it is stricter than Bitcoin Core, whose
    `decodepsbt` and `analyzepsbt` count the coin twice.

  Nothing else changes: a PSBT in which every input carries its previous
  transaction, no coin is spent twice and the amounts are real has the fee
  it had. `decodePsbt`, `signPsbt` and `inputCoins` read the PSBTs that
  `psbtFee` now refuses as they did, as Bitcoin Core does.

  `psbtFee` still gives no fee for a Taproot coin that the PSBT gives as a
  witness output only, which is what the wallet of Bitcoin Core writes when
  every input spends a Taproot coin. Its documentation and the README now
  say so, and say what a caller does with such a PSBT. The documentation of
  `inputCoins` said that a Taproot signature commits to the amount of every
  coin. It now names the exception: with a sighash type that has
  `ANYONECANPAY`, the signature commits to the amount of its own coin only.

- **The JSON identity tests compare the two encoders of a type.**
  `testJson`, and with it every `JsonBox` and `MarshalJsonBox` given to
  `testIdentity`, makes one example more for each type: what `toEncoding`
  writes must be the JSON value of `toJSON`, as the documentation of aeson
  asks, and what `marshalEncoding` writes must be the value of
  `marshalValue`. The two identities that the helpers had do not show it. A
  parser passes over a member that it does not know, so a `toEncoding` with
  a member more than `toJSON` came back as the value, and every test
  passed. A program then gives two JSON forms of one value: one where it
  answers through `toEncoding`, as haskoin-store does, and another where it
  calls `toJSON`. Every type of the library keeps the rule today. A spec of
  another package that gives its own types to these helpers runs the new
  example too, and it fails for a type whose encoders differ.

- **`SerialBox` asks for the `Serialize` and `Binary` instances of its
  type, and `testIdentity` compares them with `Serial`.** A type of the
  library has its binary form under three classes: `Serial`, `Serialize`
  of cereal and `Binary` of binary. `testSerial` runs `serialize` and
  `deserialize` alone, so the suite never ran most instances of the two
  other classes: a `Binary` instance of a derivation path that read every
  input as the empty path passed every test. Programs call exactly those
  instances. haskoin-node reads the header of each peer message with
  `Data.Serialize.decode` and stores its block nodes through cereal.

  ```haskell
  data SerialBox
    = forall a.
      (Show a, Eq a, Typeable a, Serial a, Serialize a, Binary a) =>
      SerialBox (Gen a)
  ```

  Before, the box asked for `Serial` alone. For each box `testIdentity`
  now makes two examples more, with the new `testInstancesAgree`: cereal,
  then binary, writes the bytes of `serialize` and reads those bytes back
  as the value, with nothing left. The rule is on the bytes: an instance
  with another form of its own is an identity too.

  The box asks for the three classes, and not a second box beside it, so
  that the compiler gives the rule to every boxed type: a spec cannot pick
  a weaker box. To migrate a `SerialBox` of a type that has `Serial`
  alone, give the type the two instances (`put = serialize`,
  `get = deserialize`), or call `testSerial` on its generator, which keeps
  its type. The suite does the second for `PrivateKey`, which gets no new
  instance.

  Six types with a `Serial` instance had no box, and get one, so that the
  rule reaches every `Serialize` and `Binary` instance of the library:
  `BlockTxn`, `CompactBlock`, `Fingerprint`, `HostAddress`, `Sig` and
  `XOnlyPubKey`. `TxHash` gets one too. `Fingerprint`, `Sig` and
  `XOnlyPubKey` also get a `JsonBox`. No instance of the library differed.
- **The Merkle root of a block allocates 20 times less and takes 43% less
  time.** `hash2` wrote its two hashes through `runPutS`, which allocated
  about 10 kB for 64 bytes; in haskoin-node it was the largest allocation of
  the block download. It is now the new `doubleSHA256Pair` of
  `Haskoin.Crypto.Hash`, which copies the two hashes next to the SHA-256
  context and allocates only its result. `buildMerkleRoot` ports
  `ComputeMerkleRoot` of Bitcoin Core: it writes each level over the one
  below in one array instead of building a node for every hash. With the
  release build, `hash2` takes 0.86 µs and 504 bytes, from 1.37 µs and
  9.7 kB, and the root of 2,000 transactions 1.86 ms and 924 kB, from
  3.27 ms and 20 MB (bench group `merkle`). The digests of signatures
  (legacy, BIP 143 and Taproot, and the hashes their inputs share) and the
  outpoints and transaction hashes that a Bloom filter is tested with are
  written with `encodeDirect` instead of `runPutS` too. The results are the
  same bytes.
- **The frame of a peer-to-peer message allocates a fraction of what it
  did.** `messagePayload` writes the payloads of `inv`, `getdata`,
  `notfound`, `getheaders`, `getblocks`, `headers`, `ping`, `pong` and
  `feefilter` with `encodeDirect` (their serializers are now `INLINEABLE`),
  `checkSum32` hashes through `doubleSHA256` instead of the pure interface
  of crypton, and the new `encodeMessage net msg` gives the bytes of
  `runPutS (putMessage net msg)` without the builder of cereal. `getMessage`
  no longer copies the payload before it parses it. With the release build
  (bench group `framing`), for a `getdata` of 16 entries: `messagePayload`
  260 ns and 710 B, from 1.20 µs and 9.3 kB; `runPutS . putMessage` 3.5 µs
  and 7.7 kB, from 5.4 µs and 19 kB; `encodeMessage` 2.9 µs and 2.1 kB.
  Reading a block of 1.1 MB from its message allocates 7.1 MB, from 8.3 MB.
  The bytes are the same, tested against the old encoders.
- **CI checks the length of the lines and the comments that a change adds,
  and the benchmarks check what they time.** The rules of the repository
  ask for lines under 120 characters and for no new problem in the comment
  check of `haskell-dev docs`, and CI checked neither. It now runs both,
  through the shared workflow of jprupp/tools, on what a change adds only:
  about 1450 long lines and 138 problems of the comments are older than the
  rules, and `known-doc-problems.txt` lists those problems. The workflow
  gets a token that can only read the repository. Each benchmark of a
  function that can fail, such as the decoders of the group `serial`,
  `getMessage`, `decodeBase58Check` and `scriptToAddressBS`, first checks
  its result, and a wrong one stops the run: a decoder that failed at once
  was timed as fast.

### Fixed

- **The protocol machines send the whole locator in every `getheaders`,
  whatever the `Env` knows.** The machine of Bitcoin Cash Node built its
  locators by walking `blockAtHeight`, and the locator of a header learned
  in the same step (both machines, after a full `headers` message) by
  walking the ancestors of the header in the `Env`. A walk ended at the
  first block that the `Env` lacked, and a caller that looks up only the
  blocks that a step names, as haskoin-node does, got a locator cut short:
  the first `getheaders` of Bitcoin Cash Node carried the best header alone,
  where the node sends about 18 entries from its parent. Such a locator
  looks valid, and a peer on another branch answers it from the genesis
  block. Both machines now take the locator of a known block from
  `locatorFrom` (`CChain::GetLocator` of Bitcoin Cash Node 29.2.0,
  `GetLocator` of Bitcoin Core 32.1), and that of a header of the message
  from the message above its parent and `locatorBelow` below it
  (`learnedLocators`); `locatorHeights` gives the heights of a locator. The
  initial `getheaders` and the chain-sync `getheaders` find the parent of
  their block with `parentHashOf`, which raises an error when the `Env`
  lacks the header, where they fell back to the block itself or the tip. The
  specs of both machines check the locators with an `Env` that has the holes
  of haskoin-node's (`test/ProtocolChain.hs`), and the differential tests
  compare the locator after 2000 headers on a tip of 200 blocks with both
  nodes'. For the same reason the machine of Bitcoin Cash Node answered
  nothing to a `getheaders` or `getblocks` whose locator it did not know
  when the `Env` lacked the genesis block: it took the tip for the fork,
  where `FindForkInGlobalIndex` gives the genesis block, and now starts at
  height 1. The block download, the direct fetch after `headers`, the
  announcements and `PeerHasHeader` walked `headerOf` and `blockAtHeight`
  too: with such an `Env`, Bitcoin Core fetched nothing and Bitcoin Cash
  Node asked for the best block of the peer alone. They take every ancestor
  from the new field `ancestorOf` (`learnedAncestors` for headers of the
  step, `lastCommonAncestor` for the fork), and a block of the state that
  the `Env` does not know is an error (`knownBlock`), where it meant no
  download or an `inv` in place of `headers`. `PeerHasHeader` of Bitcoin
  Core is now exact off the active chain, where it compared hashes.

- **`mnemonicToSeed` gives the same seed for a passphrase in every build: it
  refuses a passphrase with a code point that Unicode does not assign.**
  The passphrase is normalised with the Unicode data of the build, from the
  package `unicode-data`, which the bounds of this package let be any version
  from Unicode 14 on. A code point that a version leaves unassigned can get a
  decomposition or a combining class in a later one: Unicode 17 made U+A7F1
  a modifier letter whose NFKD form is S, and added 34 combining marks. A passphrase
  with such a code point gave one seed with the older data and another with
  the newer, so a program built again could show none of the funds of its
  wallet. An assigned character keeps its NFKD form in every later version,
  so a seed that `mnemonicToSeed` gives now stays the same. The refusal is
  stricter than BIP-39, which promises a seed for every passphrase, as the
  limit of 30 combining characters is: a refusal is seen when the
  passphrase is chosen, a changed seed is not. Noncharacters such as U+FDD0
  are refused too. Private use characters are assigned, and are taken. The
  README now states both limits of a passphrase.
- **`decodePsbt` names the PSBT of Bitcoin Cash Node when it refuses one,
  and the documentation says that the two formats differ.** Bitcoin Cash
  Node writes the coin of an input under the key 0x00 as an output, where
  BIP 174 has the previous transaction. `decodePsbt` refused such a PSBT
  with `the value of the key 0x00 is not a transaction: it does not decode`,
  which does not tell the cause. It now says
  `is an output, the form of Bitcoin Cash Node, and not the previous
  transaction of BIP 174`. Nothing else changes: the library reads and
  writes BIP 174 on every network, and signs for Bitcoin Cash as before.
  The README, the module header and the Haddock of `decodePsbt` did not
  say that the PSBT of the library and the one of the node do not pass
  between them once they hold a coin. They now say it, with the reasons
  and with what a caller does. Three tests: a PSBT that Bitcoin Cash Node
  29.2.0 made; a value under the key 0x00 that is no transaction and no
  output, which no test had; and a previous transaction whose bytes also
  read as an output, as those of one short transaction in 256 do, which
  is read as before.
- **One invalid vector of `data/psbt_bip174.json` is the one of BIP 174
  again.** The BIP changed its case "PSBT with invalid output witnessScript
  typed key" in November 2026: the key has 2 bytes where it had 33. The
  file had the earlier form. `decodePsbt` refuses both, for the same reason.
- **The README says that `decodePsbt` refuses a PSBT of version 2 whose
  inputs require lock times that no transaction can have,** which the
  Haddock of `decodePsbt` already said. The module header of
  `Haskoin.Transaction.Psbt` names `psbtFee` among the functions whose
  Haddock tells where the module does not do as Bitcoin Core.
- **`bsToInteger`, `integerToBS` and `putInteger` take close to linear
  time.** Each took one byte at a time and moved the whole number at every
  step, so its time grew with the square of the length: on the release
  build `bsToInteger` took 0.5 s for 128 kB, and `integerToBS` and
  `putInteger` 5 s for 512 kB. They now cut the number in halves, as
  `getInteger` and the Base58 encoder already did with code of their own:
  3 ms and 5 ms for those sizes, and under 0.2 s for 8 MB. The short
  numbers of the library are quicker too. A number of 32 bytes is read in a
  fifth of the time and written in two thirds of it, and the chain work of
  a header is written and read back in a quarter. No answer changes:
  `integerToBS` still raises an error for a negative number, and
  `putInteger` writes the bytes it wrote. The library has one reader of
  bytes into a number now, `bsToInteger`, in place of three. Three tests
  have a time limit that the old code missed five times over.
- **`convertBits` refuses two widths whose sum wraps around.** It added its
  two widths and compared the sum with 64. For a width near the largest
  `Int` the sum is a negative number, which passed the check:
  `convertBits True 8 9223372036854775800 [1, 2, 3]` gave `Just [0]`, and
  `convertBits True 5 9223372036854775804 [1]` threw `arithmetic overflow`
  out of pure code. Both give `Nothing` now, as the Haddock said. The
  library calls the function with the widths 5 and 8 only, so no address
  changes.
- **`updateIndex` answers for a list with no end.** It counted the whole list
  before anything else, so `take 3 (updateIndex 1 [1 ..] f)` never ended and
  kept the list in memory. It now reads the list as far as the index and no
  further. A list with an end gets the answer it got.
- **The Haddock of `integerToBS` says that it raises an error for a negative
  number.** The behaviour is as before.
- **The multisig derivation functions give an error value where they
  threw.** `deriveMSAddr`, `deriveMSAddrs`, `derivePathMSAddr` and
  `derivePathMSAddrs` return `Either String`, and gave `Left` for a number
  of signatures that the keys cannot meet and for a redeem script that is
  too long. For a key without the child that was asked for, they threw
  `DerivationException` out of pure code instead: a key at depth 255, which
  has no child, an index of 2^31 or more, and a path that leads below depth
  255. A key at depth 255 is a valid extended key, which `xPubImport` reads
  as Bitcoin Core does. So a program that makes multisig addresses from the
  keys of other parties, and handles the `Left`, could still be stopped by
  the key of one party. They now give `Left "Maximum derivation depth
  exceeded"`, as every derivation does, and an index of 2^31 or more cannot
  be written (see "Changed"). Keys that derive give the addresses they gave.
- **A transaction is equal to itself however its witness list is written.**
  The witness of a `Tx` is a list beside the inputs, so one transaction has
  several lists: none or a list of empty stacks, with or without the empty
  stacks of its last inputs, with or without stacks beyond its inputs. They
  are written as the same bytes and have the same txid and witness txid.
  The derived `Eq`, `Ord` and `Hashable` compared the lists, so `==` said
  `False` for two of them, and their hashes differed. A transaction with a
  list of empty stacks was not equal to itself after a write and a read, a
  `Set` or a `HashMap` counted it twice, and `mergeTxs` refused two copies
  of one transaction with "Transactions do not match". The three instances
  now compare the version, the inputs, the outputs, the lock time and the
  witness stack of each input, as `CTransaction::Equals` of Bitcoin Core
  does. The order of two transactions that were written from different
  bytes does not change. The hash of a transaction is another number than
  before. `Show` and the field `witness` give the list as it was built.
- **`putMessage` writes a transaction in the old format on a network
  without SegWit.** It wrote a transaction with a witness in the extended
  format of BIP 144 on every network. Bitcoin Cash Node has no witness
  format: it reads the marker as an input count of zero and the flag as an
  output count of one, and `getMessage` of that network reads the same
  bytes the same way, as another transaction with no inputs. On a network
  without SegWit, `putMessage` now writes the transactions of a `tx`, a
  `block`, a `cmpctblock` and a `blocktxn` message without their witness,
  as `getNetworkTx` reads them. The transaction keeps its id. Nothing
  changes on a network with SegWit, nor for a transaction without witness.
  The `Serial` instances of `Tx`, `Block`, `CompactBlock` and `BlockTxn`
  take no network, and write the witness as before.
- **`decodeTx` says which format it read when bytes with a zero after the
  version are not a transaction.** A transaction with no inputs and one
  output gave `Left "too few bytes"`, which does not say what happened. The
  error now starts with "Read in the extended format of BIP 144, since the
  byte after the version is zero (decodeLegacyTx reads a transaction with no
  inputs): ". The Haddock of `decodeTx` and the README say which
  transaction it does not read back, and which function reads it. The error
  for bytes after a transaction, and for bytes without that zero, does not
  change.
- **`decodeTx` is ten times faster.** It was written without its argument,
  and GHC does not compile a reader for the buffer of `Haskoin.Util.Direct`
  in a function of that form: the same function written both ways differs
  by nine times. On the release build, 40 transactions of 2000 inputs and
  2000 outputs with a witness took 0.071 s, and now take 0.007 s. The
  answers do not change.
- **The JSON form of a transaction writes one witness stack per input, or
  none.** It wrote the list as it was built. A list with a stack beyond the
  inputs, or without the empty stack of a last input, gave JSON that
  `FromJSON` refuses ("The witness data must have one stack per input, or
  none"). The JSON of a transaction that was read from bytes does not
  change.
- **A merkle block is equal to itself after it is written and read.** The
  flags of a `MerkleBlock` are written as whole bytes, so a proof that
  `buildPartialMerkle` made with five flags came back with eight, and `==`
  said `False`. `Eq` and `Hashable` now compare the flags as the bytes that
  are written. Two merkle blocks that are written as other bytes are still
  not equal.
- **The generators draw the values that hid these faults.**
  `arbitraryTx`, `arbitraryLegacyTx` and `arbitraryWitnessTx` write the
  witness list another way one time in ten (`arbitraryWitnessSpelling`),
  and an input after the first has no witness one time in four.
  `arbitraryMerkleBlock` leaves its flags as `buildPartialMerkle` gives
  them half of the time, and pads them to whole bytes the other half. The
  identity tests passed before only because no generator made such a value.
  A test of another package that reads the field `witness` of a generated
  transaction, or the field `flags` of a generated merkle block, now sees
  these lists.
- **`getMessage` refuses a `sendcmpct` with an announce byte above 1 on
  Bitcoin.** It read any byte but 0 as "announce". BIP 152 says that the
  byte "MUST have a value of either 1 or 0", and Bitcoin Core 32.1
  discourages and disconnects the peer that sends another value ("invalid
  sendcmpct announce field"). With the Bitcoin Core machine of
  `Haskoin.Network.Protocol`, such a message was recorded as a request for
  compact blocks in high-bandwidth mode. The parse now fails on a network
  without a fork id: "sendcmpct: the announce byte must be 0 or 1, and it is
  2". Nothing changes on Bitcoin Cash, where Bitcoin Cash Node reads the
  byte into a `bool`, nor in the `Serial` instance of `SendCompact`, which
  has no network.
- **A `reject` with extra data that is not a hash is read.** The reader took
  any bytes after the reason for a hash, and failed with "too few bytes"
  when there were 1 to 31 of them. They are now a hash only when there are
  32 or more, and such a message is read as a `reject` without a hash.
- **The Bitcoin Cash Node machine sends a `reject` with any code from 1 to
  0xff,** as the node does. For a verdict `TxRejected` or `BlockRejected`
  whose code was not one of the eight names, it sent nothing.
- **The documentation says that the message limit of Bitcoin Cash is a fixed
  number.** A block message may have 64,000,000 bytes, twice a block size of
  32 MB. Bitcoin Cash Node works its limit out from a block size limit that
  grows when blocks fill up, and took a block message of 71,694,066 bytes on
  regtest. The README and the Haddock of `maxMessageSize` now say so, and
  how to raise the number: a caller passes its own copy of the network. A
  test states that this works.
- **The Bitcoin Cash Node machine serves the filtered block of the node.**
  For a `getdata` of a filtered block, `Haskoin.Network.Protocol.BitcoinCashNode`
  marked the transactions with one pass of `bloomRelevantUpdate`, so its
  `merkleblock` left out a transaction that stands before the one it spends,
  and the transaction was not sent. It now marks them with
  `bloomRelevantBlock`. It also appended to a list for each transaction, so
  the time grew with the square of their number: 2.2 s for a block of 20,000
  transactions without optimisation, where the marking now takes 0.15 s, and
  1.5 s for 200,000.
- **`bloomCreate` is total.** A rate above 1 or a count below 0 gave a filter
  that threw `replicate takes a nonnegative integer argument` when it was
  used, and both together could give a filter with 4,294,967,295 hash
  functions, which no peer takes and `bloomInsert` cannot finish. The
  reference nodes give no value to follow there. A count of 0 or less, or a
  rate of 1 or more, now gives the filter of no bytes, which matches
  everything, as a count of 0 and a rate of 1 already did: a caller with a
  wrong argument hears of every transaction and misses none. A rate of 0 or
  less, or one that is not a number, gives the largest filter, as before.
  `bloomCreate 0 0` gives the filter of no bytes, where it gave 36,000 bytes
  and no hash function, which matched everything too.
- **The comments of the Bloom filter say "a filter of no bytes" for the
  filter that matches everything.** The word "empty" stood for that filter
  in `bloomContains`, and for a filter with no bit set in `isBloomEmpty`,
  which matches nothing. The Haddocks of `isBloomEmpty` and `isBloomFull`
  now say what such a filter matches, and that both are true for a filter
  of no bytes.
- **The legacy Base58 form of a P2SH32 address of Bitcoin Cash is read and
  written.** Bitcoin Cash Node writes the address of a pay-to-script-hash
  output with a 256-bit hash in the legacy format when it runs with
  `-usecashaddr=0`, and reads it: the version byte of a script address, then
  the 32 bytes of the hash, 50 or 51 characters. `textToAddr`, `base58ToAddr`
  and the JSON parser of `Address` refused that text, and `addrToBase58` gave
  `Nothing` for a `Script32Address`, so a program that shows legacy addresses
  had no text for such an output. They now read and write it on the networks
  with CashAddr, and give the texts of the node. Nothing changes on the
  Bitcoin networks, which have no such address. A Base58 address may now
  have up to 51 characters before it is refused without decoding, where the
  bound was 35.
- **The documentation no longer says that a pay-to-script-hash redeem script
  above 520 bytes can never be spent on any network.** That is true on
  Bitcoin. On Bitcoin Cash a push holds up to 10,000 bytes since the upgrade
  of May 2025, and Bitcoin Cash Node 29.2.0 relays and mines the spend of a
  redeem script of up to 9,997 bytes. The library keeps the limit of 520
  bytes on every network (`maxRedeemScriptSize`): it gives no address for a
  longer redeem script, does not sign its coins and does not verify a spend
  of them, so a pay-to-script-hash multisig of 16 to 20 keys cannot be used
  through it on Bitcoin Cash. No code changed. The Haddocks of
  `maxRedeemScriptSize`, `toP2SH`, `payToScriptAddress`, `inputAddress`,
  `deriveMSAddr`, `makeSignature`, `signPsbt` and `verifyStdInput`, and the
  README, now say that the limit is stricter than that network, and why it
  stays: one limit for every chain cannot give an address that only one
  chain can spend, and a refusal loses no coins.
- **The documentation says where the emergency difficulty rule of Bitcoin
  Cash (EDA) starts, and that Bitcoin Cash Node starts it elsewhere.** The
  library applies the EDA from `edaHeight`, the block of the fork of August
  2017, and the retarget rule of Bitcoin below it. Bitcoin Cash Node applies
  the EDA to every block below the DAA. No code changed: the UAHF
  specification makes the EDA a rule of the fork block and of the blocks
  after it, the blocks below were mined under the rule of Bitcoin, and the
  library is the stricter side, since the EDA only ever asks for less work.
  Both accept the real chains, and the two differ only on a made-up chain
  that leaves the real one below the fork. The Haddocks of `edaHeight` and
  `nextWorkRequired` and the README say so, and say that `edaHeight = Just 1`
  on a network of your own gives the rule of the node at every height.
- **The protocol machines are checked against running nodes, and several
  of their rules were wrong; compact blocks can be made and rebuilt.** The
  test suite drives regtest nodes of Bitcoin Core 32.1 and Bitcoin Cash Node 29.2.0 in Podman over raw v1 connections,
  in both directions, and compares what each node sends, whether it closes
  the connection, the scores it logs and fields of `getpeerinfo` with what
  its machine does for the same inputs (`doc/protocol/README.md`, section
  "Checked against running nodes"). What they showed, now fixed:
  - Bitcoin Core offers BIP 324 by default, so an inbound connection whose
    first bytes are not a v1 `version` is taken for an encrypted handshake:
    nothing the peer sends after is a message, and the `version` that
    follows an early `verack` is never answered. The machine answered it.
    It now does what the node does (`v1PrefixMismatch` of the state), and
    takes a first frame of another magic for a peer of another network.
  - Bitcoin Core sends the `notfound` of a `getdata` after the block of
    the same pass: a request for a missing transaction and a block gets the
    block first. The machine sent the `notfound` first.
  - Bitcoin Cash Node takes each step back of a block locator before the
    step doubles. The machine doubled the step first, so the locators of
    its `getheaders` skipped blocks past the eleventh entry.
  - Bitcoin Core looks up the headers it has just accepted for the rest of
    the message: it asks at once for their blocks on a recent tip. The
    machine looked them up in the `Env` of the step, which does not have
    them yet, and asked for nothing; it now adds them for the rest of the
    step (`learnHeaders`).
  - The Bitcoin Core machine now gives the warning of the node for a
    misbehaving peer that it does not punish (`noban`, manual) as an
    `Ignore` effect, so that a caller sees that the peer misbehaved.
  - Both machines walk back from new headers to the active chain as the
    nodes do before a direct fetch: they stop at 17 blocks to fetch and
    fetch nothing if the walk did not reach the chain. Bitcoin Cash Node
    also takes the headers it accepted into its block index for the rest of
    the message, and Bitcoin Core asks for more headers with the whole
    locator of the last one.
  - Both nodes serve a `getdata` one pass at a time: the transactions at its
    front, one block, then the `notfound`; the rest waits for the next pass
    of the message loop, and the peer's next message waits for the queue.
    The machines served the whole message at once. They now keep the queue
    (`getDataRequests`, `getDataQueue` of the states) and serve a pass at
    each `Tick` and before the next message, each followed by a pass of
    `SendMessages`.
  - A machine whose `Env` gives no compact block (`compactBlockOf`) makes one
    from the block, as the node always does: Bitcoin Core sent nothing to a
    high-bandwidth peer then.
  - The machines now pass what spans peers to the rest of the node as a
    typed effect, `Hand` with a `Handoff`: a transaction announced
    (`AnnouncedTx`), received (`ReceivedTx`) or not found (`TxsNotFound`),
    for the transaction download of "Haskoin.Validation", which answers
    with `RequestTx`; and the addresses of a small `addr` message to relay
    (`RelayAddresses`), which Bitcoin Core did not hand off at all: it
    relays recent, routable addresses (`isRoutable`, as
    `CNetAddr::IsRoutable`) of a message of at most ten. Bitcoin Cash Node
    keeps its own schedule of requests to each peer unless its option
    `ownTxDownload` is off, for a program that runs the tracker across
    peers.
  - Both machines pick the blocks to fetch from a peer at each pass, as
    `FindNextBlocksToDownload` does: the blocks of its best chain that the
    node lacks and nobody fetches, within 1024 blocks of the last block
    both have. They waited for a `RequestBlock` that nothing sent.
  - A payload that does not parse gives an explicit `Ignore` on both
    machines (after the `reject` of Bitcoin Cash Node): both nodes drop it
    and keep the connection.

  For programs that run a machine as their own side of a connection, the
  `Options` take the services to offer (see "Breaking changes"), and the
  Bloom filter rules of Bitcoin Cash Node follow them, as upstream reads
  them.

  Added: `Haskoin.Crypto.SipHash` (`sipHash24`, with the vectors of its
  specification), one implementation that the mempool's
  `Haskoin.Validation.BitcoinCore.Mempool.TxRequest` now uses too; and in
  `Haskoin.Network.CompactBlock` the short ids (`ShortIdKind`,
  `shortIdKind`, `shortIdKey`, `shortId`), `compactBlock`, `rebuild` and
  `fill`, the counterparts of `CBlockHeaderAndShortTxIDs` and
  `PartiallyDownloadedBlock`, ported from haskoin-node. `CompactVerdict`
  moved there from `Haskoin.Network.Protocol.Types`, which still exports
  it. The short ids are checked against a compact block that each node
  sent.

- **Review of the money-critical parts of 4.0.0.**
  - Hybrid validation skips the scripts of a buried block only once the
    tip of the header chain has the minimum chain work of the network, as
    Bitcoin Core and Bitcoin Cash Node ask before they skip a script under
    assumevalid. Before, 100 blocks of any work buried a block: on Bitcoin
    Cash a branch from a block of months ago falls to the minimum
    difficulty within a few blocks (aserti3-2d), so a node fed such a
    chain by its peers alone took blocks that spend coins without their
    signatures. `validationLevel` and `processBlockHybrid` take the tip as
    a `BlockNode` (its height and work) instead of its height, and say that
    the block must be on the chain of that tip.
  - `MuHash.insertMany` and `MuHash.removeMany` call the C kernel with at
    most 256 items at a time. An unsafe foreign call holds up every garbage
    collection of the program while it runs, and the coins of a whole
    block in one call (millions in a Bitcoin Cash block of 32 MB) stopped
    every thread for seconds. The values are the same.

### Removed

- `DerivationException`, `tryDerivePath` and `tryDerivePubPath`: no
  derivation throws, and `derivePath` and `derivePubPath` return
  `Either String`.
- The constructors `HardStep` and `SoftStep` of a derivation path: `(:|)`
  and `(:/)` are the constructors.
- `ShortBlockHash` and `shortBlockHash`: the memory header store is keyed by
  the whole block hash.
- The field `replaceByFee` of `Network`.
- The `MarshalJSON Network Address` instance, which raised an error for an
  address without text on the network: `addrToJSON`, `addrToEncoding` and
  `addrFromJSON`.
- The `Enum` instance of `SigHashFlag`: `sigHashFlagValue`,
  `sigHashFlagOfValue` and `sigHashFlags`.
- The constructor of `Word5`, from the exports, and its `Ix` instance, so
  that a five-bit word is always below 32.
- **The documentation says that a WIF or an extended key with white space
  around it is refused.** Bitcoin Core skips white space before and after a
  WIF, an address or an extended key in Base58. The library refuses it, as
  the Haddock of `textToAddr` already said for an address. The Haddocks of
  `fromWif`, `xPrvImport`, `xPubImport` and `decodeBase58` now say so too,
  and the README says it for all three kinds of text. No code changed: a refusal cannot give a wrong key, and the
  caller trims the text. Tests of a WIF and of an extended key with white
  space around them hold the behaviour.
- **Sentences of the README and the Haddocks that were false.** No code
  changed.
  - The README said that `extractMatches` checks a partial tree from a
    `merkleblock` message against its Merkle root. It takes no root: it
    returns the root that the tree builds, and a made-up tree gives `Right`.
    `merkleBlockTxs` compares the root with the header, and the README now
    names it.
  - The Haddock of `scriptToAddressBS` said that a Taproot output takes about
    a fifth of the time it took in 1.6.0. It takes about a tenth, and a data
    carrier about an eighth.
  - The documentation said that a Taproot leaf of version `0x50` can never be
    spent. A node takes its spend in a block when the control block starts
    with `0x51` or comes before an annex, and does not relay it. BIP 341 does
    not allow the version, and `checkTapTree` and `encodeTaprootWitness`
    still refuse it.
  - The list of what the library does not include names the short ids of
    BIP 152 and the filters of BIP 158: the library reads and writes their
    messages, but cannot compute either.
  - The message of the testnet4 genesis block lost its two slashes on its
    page, five links of the Haddocks led nowhere, and 16 module headers
    named their module by an old name. `Haskoin.Network.Data` has a header.

## [3.0.1] - 2026-11-30

### Fixed

- **The tests with a time limit on a large transaction no longer fail on a
  slow or busy computer.** Sixteen tests check that `signTx`, `verifyStdTx`,
  `judgeInputs`, `signPsbt`, `finalizePsbt` and `mergeTxs` hash a transaction
  once and not once for each input, by a limit on their time. With 5000
  inputs and a limit of three seconds, the slowest of them took over a
  second built with optimisation, and one went over the limit on the
  builder of Stackage, which is twice as slow. The transaction now has 1000
  inputs and 200,000 outputs, and the limit is eight seconds: the code takes
  0.4 seconds at most, and code that hashes for each input takes 35 or
  more. The old sizes left little room on that side too: built with
  optimisation, code that hashes for each input took 3.3 to 3.8 seconds
  for 5000 inputs, just over the limit. Only the tests changed.

## [3.0.0] - 2026-11-25

This release breaks backwards compatibility in three places:

- The `Network` record has a new field, `asertAnchorBlock`, so code that
  builds a `Network` field by field, or uses its constructor positionally,
  must change. Code that only reads networks, or updates a copy of one,
  compiles as before.
- On Bitcoin Cash, outputs that hold CashTokens now have an address. An index
  of addresses built with an earlier version must be rebuilt, or have these
  outputs added, before it runs with 3.0.0: see "Upgrading an index of
  addresses" below.
- The Bitcoin Cash testnet3 is renamed `bchTest3`, with the name `bchtest3`
  for `netByName`, from `bchTest` and `bchtest`: see "Changed" below.

Bitcoin testnet3 is deprecated and still works.

### Added

- **Protocol machines of the reference nodes.** The new module
  `Haskoin.Network.Protocol`, a separate import, models how the reference node
  of each network treats one peer, as a pure state machine translated from the
  upstream source: Bitcoin Core 32.1 (`Haskoin.Network.Protocol.BitcoinCore`)
  for `btc`, `btcTest`, `btcTest4` and `btcRegTest`, and Bitcoin Cash Node
  29.2.0 (`Haskoin.Network.Protocol.BitcoinCashNode`) for `bch`, `bchTest3`,
  `bchTest4` and `bchRegTest`. `machine` picks the machine of a network with
  the node's default options, `start` opens a connection from a `Setup` and
  `step` feeds it a message, a framing error, a tick or a notification. Each
  `Effect` (send, ignore, misbehaviour score, discourage, ban, disconnect)
  carries a `Cite` of the upstream file and line that decides it. Connection
  types, the permissions of whitelisted peers, node options such as
  `-blocksonly`, and the timers of both nodes are modelled; validation and the
  state of the chain and the mempool come from an `Env`. The vocabulary is in
  `Haskoin.Network.Protocol.Types`.
- **A report of the protocol of both nodes,** `doc/protocol/README.md`, with
  one file per node: every rule with a link to its upstream line and the
  Haskell function that implements it, the differences by network, by
  permission and by connection type, and where the two nodes differ. The
  script `scripts/protocol-cites.sh` prints every citation of a machine next
  to the upstream line it names, to check them and to bring the machines to a
  new release.
- **The opcodes of Bitcoin Cash.** `ScriptOp` has constructors for the
  introspection opcodes of May 2022, `OP_INPUTINDEX` (0xc0) to
  `OP_OUTPUTBYTECODE` (0xcd), the token opcodes of May 2023,
  `OP_UTXOTOKENCATEGORY` (0xce) to `OP_OUTPUTTOKENAMOUNT` (0xd3), and
  `OP_RESERVED3` and `OP_RESERVED4` (0xd4, 0xd5). These bytes used to parse as
  `OP_INVALIDOPCODE`. Code that matches every constructor of `ScriptOp` must
  handle them.
- **Bitcoin Cash names of renamed opcodes,** as pattern synonyms: `OP_BEGIN`,
  `OP_UNTIL`, `OP_SPLIT`, `OP_NUM2BIN`, `OP_BIN2NUM`, `OP_DEFINE`, `OP_INVOKE`,
  `OP_LSHIFTNUM`, `OP_RSHIFTNUM`, `OP_LSHIFTBIN` and `OP_RSHIFTBIN` are the
  same values as `OP_VERIF`, `OP_VERNOTIF`, `OP_SUBSTR`, `OP_LEFT`,
  `OP_RIGHT`, `OP_RESERVED1`, `OP_RESERVED2`, `OP_2MUL`, `OP_2DIV`,
  `OP_LSHIFT` and `OP_RSHIFT`, as `OP_CHECKSIGADD` already was for
  `OP_CHECKDATASIG`.
- `opName` gives the name of an opcode on a network, as `GetOpName` of
  Bitcoin Core 32.1 or of Bitcoin Cash Node 29.2.0 gives it. A network and its
  testnets share their names.
- **CashTokens (CHIP-2022-02).** The new module `Haskoin.Script.CashToken`,
  exported by `Haskoin.Script` and `Haskoin`, reads and writes the token
  prefix that Bitcoin Cash puts at the front of the script field of an
  output that holds tokens. `splitTokenData` splits a script field into a
  `TokenData` (category, fungible amount, and an `NFToken` with its
  `TokenCapability` and commitment) and the locking script after it.
  `encodeTokenPrefix` writes a prefix. `TokenData` has `Serial`, `Binary`,
  `Serialize`, `Read`, `Show` and JSON instances; the JSON is that of the
  CashTokens test vectors and of the RPC of Bitcoin Cash Node, with the
  amount as a string. The parser reads the amount strictly: a string of
  decimal digits without a leading zero, or a whole number whose exponent is
  checked before the number is built. The official test vectors of the token
  prefix, 62 valid and 55 invalid, are in `data/` and pass.
- `tokenAwareAddress` gives the token-aware CashAddr of a P2PKH, P2SH or
  P2SH32 address (type 2 or 3), and `plainAddress` turns a token-aware
  address back into its plain form.
- `arbitraryTokenData` and `arbitraryNFToken` in `Haskoin.Util.Arbitrary`.
- **A generator of signed transactions with one input written another way,**
  to test a verifier: the new module `Haskoin.Util.Arbitrary.Spelling`,
  exported by `Haskoin.Util.Arbitrary`. The other generators make what
  `signTx` writes, so a verifier that is wrong about any other form passed
  every test made from them. `arbitraryRespelled` makes a signed transaction
  of one to four inputs with one input in the `Spelling` asked for, and gives
  it with the outputs that it spends (`Respelled`). Every signature in it is
  good. The spellings are a longer push in an input script (`LongPush`), a
  longer push of a nested witness program (`LongProgramPush`), a high S
  (`HighS`), a key in the hybrid form (`HybridKey`), an uncompressed key in a
  SegWit input (`UncompressedKey`), a redeem script or a witness script in
  other bytes than the coin commits to (`UncommittedScript`), and a coin
  locked to another spelling of the script that was signed
  (`UnsignedScript`). The documentation of each says what the nodes of
  Bitcoin and of Bitcoin Cash do with it. The properties of the test suite
  state the answers of `verifyStdTx` and `judgeInputs` for each spelling on
  each chain.
- `arbitrarySigningDataOf` is `arbitrarySigningData` for coins that the
  caller chooses. `arbitraryLegacySigInput` and `arbitraryWitnessSigInput`
  are the two halves of `arbitrarySigInput` without Taproot.
- `roundIterations` in `Haskoin.Crypto.Keys.Slip39`: the PBKDF2 iterations of
  one round of the SLIP-39 cipher at an iteration exponent, 2500 × 2^e. The
  cipher computed this count in place. It has a name so that a test states
  it at each of the 16 exponents: one encryption at the exponent 15 takes
  minutes, and no test had an exponent above 3. The cipher itself is now
  tested at the exponents 4 and 5, and a share is read and written with
  every field of its header at its highest value.
- **The tests compare the SLIP-39 shares that `generateSharesFrom` draws with
  expected ones.** They checked that drawn shares rebuild the secret, and
  shares do that also when a random value is replaced by zeros, where one
  share shows most of the secret. A source that gives the random values of a
  case of `data/slip39_split.json` must now give the mnemonics of that case,
  and two draws from the system must differ. The documentation of
  `generateSharesFrom` says in which order it asks its source for bytes: the
  order of the reference implementation.
- **The identity helpers of `Haskoin.Util.Arbitrary` have tests of their
  own.** `testIdentity` and the five tests that it makes, for `Read` and
  `Show`, JSON, `MarshalJSON`, `Serial` and `Marshal`, are what about 200
  tests of this library and the tests of the programs built on it rest on.
  Nothing checked that they can fail: with the comparison taken out of any
  of the five, every test passed. The new spec runs them on a type whose
  five forms are right, which must pass, and on types with one fault each,
  which must fail in the example of that fault and in no other. It also
  states the names of the groups and of the examples, which `--match`
  patterns rely on.
- **The `Network` record holds the aserti3-2d anchor block where it is known**,
  in the new field `asertAnchorBlock`: block 661647 on Bitcoin Cash mainnet
  and block 16844 on testnet4, the constants of Bitcoin Cash Node.
  `asertAnchor` then finds the anchor with one walk down the skip pointers,
  about 80 reads at height 100,000, instead of a binary search of about 1,500
  reads, so `connectBlock` and `nextWorkRequired` are fast on those networks too, not
  only `connectBlocks`. The constant is checked against the chain: a chain that
  does not hold that block at that height still gets the search, but the
  block itself is trusted to be the anchor: a custom network must give the
  first block whose median time past reaches the activation time. Code that
  builds a `Network` record field by field must now set this field.
- **`taprootTxHashes` and `taprootSigHashWith` give the Taproot digests of
  one transaction from the hashes that they share.** The digest of BIP 341
  commits to four hashes over all the inputs of the transaction and to one
  over all its outputs, which are the same for every input: the BIP says
  that they "may be cached across signatures of the same transaction".
  `taprootTxHashes` computes them once, from the transaction and the output
  that each input spends, into a value of the new type `TaprootTxHashes`.
  `taprootSigHashWith` then gives the digest of one input, for a hash type,
  an annex and a leaf, in a time that does not depend on the size of the
  transaction. `taprootSigHash` is unchanged and gives the same digests: it
  is the function for a single digest, since it hashes the whole
  transaction at each call. Code that calls it for every input of a
  transaction should change to the two new functions.
- **`txSigHashes` and `txSigHashForkIdWith` give the BIP 143 digests of one
  transaction from the hashes that they share.** The digest of BIP 143 is
  the one of a SegWit version 0 input on Bitcoin and of every input on
  Bitcoin Cash. It holds three hashes over all the inputs and all the
  outputs of the transaction (`hashPrevouts`, `hashSequence` and
  `hashOutputs`), which are the same for every input. `txSigHashes`
  computes them once, into a value of the new type `TxSigHashes`, and a
  function takes that value in place of the transaction:
  `txSigHashForkIdWith`, `txSigHashCashTokenWith` and `txSigHashWith` in
  `Haskoin.Script.SigHash`, `makeSignatureWith` in
  `Haskoin.Transaction.Builder`, and `makeSigHashWith` in
  `Haskoin.Transaction.Builder.Sign`. Each gives what the function without
  `With` gives, and fails as it does. `sigHashesTx` gives the transaction
  back. The functions without `With` are unchanged: each is the function
  for a single digest, since it hashes the whole transaction at each call.
  The legacy digest of Bitcoin shares nothing between the inputs, so
  `txSigHashWith` saves time on a network with a fork id only.
  `inputSpends` in `Haskoin.Transaction.Builder.Sign` gives the input script
  and the witness stack of each input of a transaction, which is what
  signing an input changes.

- **What can be said of a transaction without a full node.** The new module
  `Haskoin.Transaction.Judge`, a separate import, has the checks that a
  program can make of a transaction with no interpreter of scripts, given
  the outputs that it spends.
  - `judge` is for a transaction that somebody wants to publish: its coins
    are there and unspent, it pays no more than it holds, its lock time has
    passed, it is no larger than nodes relay and has no dust, its input
    scripts only push data, its version is one that nodes take, its tokens
    follow the rules of Bitcoin Cash, and no signature of a coin locked to
    one key is forged. It moved here from haskoin-store, where it has
    judged what clients post since 1.13, with `Coin`, `Refusal`, `Rules`,
    `maxTxSize`, `maxStandardSize`, `isDust` and `tokenRules`. `rulesAt`
    gives the rules at a height and a median time.
  - `judgeRelayed` is new, for a transaction that a peer sent as one that
    its node took. It refuses only what no node takes whatever its policy:
    no inputs or outputs, an output spent twice, a coinbase, more paid than
    held, tokens of Bitcoin Cash that break their rules, and a forged
    signature of a coin locked to one key. It leaves out every rule of
    relay, since the policy of a node is its own, and the lock time, which
    a node holds to the block that it is at.
  - Both say whether every signature was verified, or name the first input
    that could not be judged, which is no refusal: what to do with such a
    transaction depends on who vouches for it.
  The names of the module are not exported by `Haskoin`, where `Coin` is
  already a class.

### Deprecated

- **Bitcoin testnet3, `btcTest`.** Using it gives a deprecation warning; use
  `btcTest4`. Bitcoin Core has deprecated testnet3 and says it will remove it
  in an upcoming release. It stays in `allNets` and `netByName` still finds
  it, and a later major version will remove it. `bchTest3` is not deprecated:
  Bitcoin Cash Node still supports testnet3 without a notice.

### Changed

- **`signPsbt` and `finalizePsbt` take one input at a time, as BIP 174 and
  Bitcoin Core do.** They used to refuse a whole PSBT, with a reason, for
  many faults of one input. The parties of a transaction fill a PSBT in
  turn, so an input that one party cannot sign or finalize is the normal
  case. BIP 174 says "If a Signer cannot sign a transaction, it must not add
  a Partial Signature" and "For each input, the Input Finalizer determines
  if the input has enough data to pass validation". Each rule below was
  compared with Bitcoin Core 32.1 on regtest. The order followed is: the
  BIPs, then Bitcoin Core, then the safer choice. A caller that relied on a
  refusal now finds the input without a signature, or not final: compare
  the inputs before and after, or call `psbtTransaction`, which tells
  whether every input is final.
  - **What still refuses a PSBT.** In `signPsbt`, a sighash type: one that
    no node accepts or that the signer does not accept
    (`acceptedSigHashes`), on any input that has its coin and is not final,
    as BIP 174 asks. New, as in Bitcoin Core: a signature already on an
    input that is of another type than the one the input is signed with
    ("a signature of the input does not use the sighash type 1"). In both
    functions, a previous transaction that is not the one its input spends,
    which `decodePsbt` does not read either. `finalizePsbt` refuses nothing
    else.
  - **What `signPsbt` now leaves unsigned instead of refusing.** A redeem
    script or a witness script that does not hash to the coin, or that the
    coin has no use for (BIP 174 has the signer check both; Bitcoin Core
    signs a coin that carries a script it does not use). A legacy coin
    known from its witness output only. A SegWit version 0 coin known from
    its witness output only, when the signer wants the previous transaction
    (`requirePreviousTx`, still the default). A legacy input asked to sign
    `SIGHASH_SINGLE` with no output at its index, and a Taproot input in
    that case. An uncompressed key on a SegWit version 0 coin gets no
    signature, and the other keys of that coin are still signed with.
  - **What `finalizePsbt` now leaves not final instead of refusing.** A
    signature that it would use and that does not verify, is no signature,
    has a high S or is of an uncompressed key on a SegWit version 0 coin. A
    signature of another sighash type than the input names, or than
    `SIGHASH_ALL` (`SIGHASH_DEFAULT` on a Taproot coin) when it names none.
    A Taproot leaf whose control block does not commit it to the coin.
  - **The coin of an input is the output of its previous transaction when
    the input has one.** A witness output beside it is not read, as Bitcoin
    Core does not read it. `signPsbt`, `finalizePsbt`, `inputCoins` and
    `psbtFee` used to refuse a witness output that was not that output.
  - **`signPsbt` keeps the signatures that an input has.** It used to sign
    again and replace them. A key that has a partial signature is not
    signed with again. A Taproot input that has a key path signature gets
    no other signature, and a leaf keeps the signature under its key.
  - **A Taproot input gets a key path signature or leaf signatures, not
    both.** When the signer holds the internal key and the key of a leaf,
    it signs the key path alone, as Bitcoin Core does.
  - **`signPsbt` signs the key path of a Taproot coin whose output key is
    the key of the signer,** when the input names no internal key that
    gives the coin. Such a coin pays to a key with no tweak, as the
    descriptor `rawtr()` of Bitcoin Core makes one.
  - **`signPsbt` signs a Taproot leaf as Bitcoin Core does:** by the leaf
    version in the value of its entry, whatever its control block holds,
    and with the key of any record of that key, whichever leaves the record
    lists. It used to want a control block that commits the leaf to the
    coin, and a record that lists the leaf. A signature of a leaf that is
    not in the tree of the coin spends nothing, and `finalizePsbt` makes a
    witness only of a leaf that its control block commits.
  - **`finalizePsbt` builds the final script that Bitcoin Core would build,
    and verifies the signatures that it uses.** A multisig takes the
    signatures of its first keys that have one. A Taproot coin takes its key
    path signature, or else the signed leaf with the shortest control
    block, where it took the first signed leaf. A signature that the final
    script does not use is no longer verified, so it cannot stop an input
    that is ready. When the script that Bitcoin Core would build does not
    pass, the input is left: no other choice of signatures is tried.
  - **`finalizePsbt` no longer looks at a redeem script or a witness script
    that the coin has no use for,** as Bitcoin Core does not: BIP 174 gives
    that check to the signer.
  - **`finalizePsbt` clears the fields of the signers from an input that is
    final already,** as it does from the inputs that it finalizes.
  - **Edge cases closed.** `signPsbt` signed a P2WSH coin whose witness
    script is a witness program, and `finalizePsbt` then refused that
    signature: no signature spends such a coin, and both now leave it.
    `signPsbt` signed a SegWit version 0 coin of more than 21 million
    bitcoin, which Bitcoin Core does not. On a network without SegWit, a
    script of the form of a Taproot output was handled as a Taproot coin.
    `signPsbt` did not check the sighash type of an input whose coin script
    does not parse.
  - **Where the library does not do as Bitcoin Core, and why.** BIP 174
    decides: `signPsbt` leaves an input with a script that its coin has no
    use for; `signPsbt` refuses a sighash type that it does not accept on a
    coin that anyone can spend, which Bitcoin Core counts as signed;
    `finalizePsbt` leaves an input that asks for the sighash type 0 and has
    a partial signature; `psbtTransaction` extracts a final input that has
    no coin; `combinePsbt` keeps every entry of a final input. BIP 174 lets
    the signer choose: it wants the previous transaction of a SegWit
    version 0 coin by default. Bitcoin Core has a problem: `signPsbt` adds
    no key path signature with an internal key that does not give the coin,
    and none with `SIGHASH_SINGLE` on a legacy input without an output at
    its index. The library has a limit: it signs no leaf of more than one
    key, no script that is not a standard template, no P2SH coin whose
    redeem script is over 520 bytes, and it knows no descriptor, so it
    finds an internal key or a redeem script in the PSBT only.

- **`decodePsbt` follows the BIPs field by field, and Bitcoin Core where
  they are silent.** The decoder and `decodepsbt` of Bitcoin Core 32.1 were
  compared on the 168 PSBTs of the BIPs and of the tests of Bitcoin Core,
  and on 89 hand-made cases. They now give another verdict for one PSBT of
  the 168, where they did for 19.
  - **Read now, as Bitcoin Core reads them.** A redeem script or a witness
    script, of an input or of an output, and a leaf script of the script
    tree of an output, that are no list of opcodes: BIP 174 and BIP 371
    give them as bytes. A Taproot signature of 65 bytes whatever its last
    byte: BIP 371 gives its length only. The function that gives the field
    refuses such bytes (`inputRedeemScript`, `outputTapTree`, `tapKeySig`),
    and `signPsbt` and `finalizePsbt` leave the input as it is.
  - **Refused now, as Bitcoin Core refuses them.** A MuSig2 field of BIP
    373 that is out of shape: an aggregate key or a participant key that
    is no compressed public key on the curve, a public nonce that has not
    66 bytes, a partial signature that has not 32. The ten invalid PSBTs
    of BIP 373 were read. A hash preimage under a key that is not a hash
    of the size of its algorithm. A global extended key of depth 0 that
    has a child number or a parent fingerprint, which BIP 32 gives to no
    master key.
  - **Refused now, by BIP 174 alone.** A hash preimage that does not hash
    to its key: the preimage "must equal the key when run through" the
    algorithm of its field. Bitcoin Core reads it.
  - **`finalizePsbt` clears the hash preimages and the MuSig2 fields** of
    an input that it finalizes, as Bitcoin Core drops them.
  - **Where the decoder still does not do as Bitcoin Core.** A BIP is
    stricter, and Bitcoin Core reads what is refused here: the preimage
    above, a control block of more than 128 nodes (BIP 341), and an
    extended key whose path is not as deep as the key (BIP 174). And one
    case stays open: a PSBT of version 2 whose inputs require lock times
    that no transaction can have. Bitcoin Core reads it and gives no
    transaction. A `Psbt` always has its transaction, so it is refused.
  - The library keeps the MuSig2 fields and the preimages, and does not
    sign with them. The vectors of BIP 373 are in `data/psbt_bip373.json`.
  - The documentation said that a map is written "as Bitcoin Core writes
    it". It is written with its keys in the order of their bytes. BIP 174
    fixes no order, and Bitcoin Core writes another one, so the bytes of
    the two can differ for the same PSBT. Each reads the bytes of the
    other.

- **`signTx`, `signNestedWitnessTx`, `signInput` and `signNestedInput`
  refuse `SIGHASH_SINGLE` on any input that has no output at its index.**
  They refused it on a legacy input only, where the digest is the constant
  1, and signed a SegWit input and an input of Bitcoin Cash. That
  signature commits to no output, as one of `SIGHASH_NONE` does. No BIP has
  a rule for a signer here. The transaction signer of Bitcoin Core makes no
  such signature for any kind of input (`SignTransaction`: "Only sign
  SIGHASH_SINGLE if there's a corresponding output"; run on regtest with
  `signrawtransactionwithwallet`), nor does the one of Bitcoin Cash Node.
  The error is `signInput: SIGHASH_SINGLE without an output at the input
  index`, also for a legacy input, where it named `makeSignature`.
  `makeSignature` is unchanged: it refuses the legacy case and signs the
  others, which the PSBT signer of Bitcoin Core signs too, so `signPsbt`
  is unchanged.

- **`verifyStdInput`, `verifyStdTx` and `judgeInputs` no longer verify an
  input that a block may hold and that nodes do not relay.** They follow
  the rules by which Bitcoin Core relays an input, where they followed the
  rules of a block for three forms. A caller that hands a transaction to
  its peers when every input is verified sent these, and the peers dropped
  them. The answers were `True`, `True` and `InputVerified`. They are now
  `False`, `False` and `InputUndecided` for:
  - on Bitcoin, an input script with a push longer than its data needs: a
    signature, a key or a redeem script after `OP_PUSHDATA1`, `2` or `4`
    where a shorter push holds it. Bitcoin Core 32.1: "Data push larger
    than necessary";
  - a SegWit version 0 input with a signature checked against an
    uncompressed key: a witness key hash, native or nested, and a key or
    a key hash in a witness script. Bitcoin Core 32.1: "Using
    non-compressed keys in segwit". In a multisig witness script, the
    signatures must verify against the compressed keys after the last
    uncompressed one: `OP_CHECKMULTISIG` tries the keys from the last one,
    and Bitcoin Core relays the spend when it reaches no uncompressed key;
  - a Taproot input with an annex, by the key path or by a script path.
    Bitcoin Core 32.1: "bad-witness-nonstandard".

  A high S, a key in the hybrid form and an undefined hash type were
  refused already. An input of one key in one of these forms is still
  `InputForged` when its signature does not verify. `signInput` still signs
  a SegWit coin with an uncompressed key that it is given, and
  `verifyStdInput` now answers `False` for that input. `True` is still no
  promise that nodes relay the transaction: the rules on the whole
  transaction, such as its size, its fee and its outputs, are not looked
  at. The tests hold 16 spends that Bitcoin Core 32.1 judged on regtest
  with the relay policy of mainnet.
- **`taprootOutputKey` and `taprootScriptOutput` give no output for a
  script tree that `checkTapTree` refuses.** Their results are now
  `Either String PubKey` and `Either String ScriptOutput`. They gave an
  output for any tree, and left the check to the caller. A tree with a leaf
  deeper than 128, or with a leaf version that a control block cannot
  carry, then got an address like any other, and coins that could only be
  spent by that leaf were lost. Bitcoin Core builds no output for a tree
  deeper than 128 (`TaprootBuilder`).
  - `Left` carries the reason of `checkTapTree`, such as `checkTapTree: a
    node is deeper than 128`.
  - `taprootOutputKey` no longer calls `error` when the tweak gives no key,
    about one case in 2^128: that is `Left` too.
  - To recognise a coin that someone else paid to such a tree, or to spend
    it by its key path, pass the root in place of the tree: `MASTCommitment
    (mastCommitment tree)`. A commitment is not looked into.
  - A caller without a script tree changes one line. For a BIP 86 address:
    `outputAddress net =<< eitherToMaybe (taprootScriptOutput
    (TaprootOutput key Nothing))`.

- **Bitcoin Cash testnet3 is `bchTest3`.** The value `bchTest` is now
  `bchTest3`, and its `name`, the one `netByName` reads, is `bchtest3` instead
  of `bchtest`, in the way of `bchTest4` and `bchtest4`. With a number on both
  testnets, neither looks like the default test network of Bitcoin Cash. Code
  that names the network, and data that stores its name, must change. The
  CashAddr prefix is still `bchtest`, so addresses do not change.

- **The constants of the networks match the reference nodes,** Bitcoin Core
  32.1 and Bitcoin Cash Node 29.2.0:
  - `btc` and `btcTest` have no checkpoints, as Bitcoin Core has none. The
    minimum chain work still protects a header sync.
  - The checkpoints of `bch`, `bchTest3` and `bchTest4` are those of Bitcoin
    Cash Node: 39, 19 and 19 of them. Two checkpoints were not in Bitcoin
    Cash Node: block 504031 of `bch` and block 1188697 of `bchTest3`, the
    blocks before the DAA. It checkpoints 504032 and 1188698, the first
    blocks of the DAA.
  - `bchRegTest` has `edaHeight` and `daaHeight` of `Just 1`, from the
    heights of 0 in Bitcoin Cash Node. Regtest does not retarget, so no
    difficulty changes.
  - The regtest seeds are those of the nodes: none on `bchRegTest`, and the
    placeholder `dummySeed.invalid` on `btcRegTest`, in place of `localhost`.

- **Outputs that hold tokens have an address on Bitcoin Cash.**
  `scriptToAddressBS` and `scriptToAddress` take the token prefix off before
  they match the templates, on the Bitcoin Cash networks only. Before, such an
  output had no address: transaction e3abdbdc…f5a809 of block 978089 had none
  for four of its five outputs. The address is the plain form, CashAddr type 0
  or 1, as for an output without tokens and as Bitcoin Cash Node shows it, so
  that the coins of one script stay under one address. A script field with a
  prefix that is not valid still has no address. On Bitcoin nothing changed.

  **Upgrading an index of addresses.** An index built with an earlier version
  left these outputs out of the balances of their addresses. With 3.0.0 the
  same stored scripts have addresses, so when such an output is spent, its
  value is taken from a balance it was never added to. Rebuild the index, or
  add the outputs that hold tokens to it, before running it with 3.0.0.
  haskoin-store does the second in its migration to database version 24.

  Nothing in the address says that an output holds tokens. A server that
  lists the unspent outputs of an address must give their tokens too, from
  `splitTokenData`, or a wallet may spend them as plain coins and burn the
  tokens.
- `splitTokenPrefix` is written on top of `splitTokenData`. It accepts and
  refuses the same prefixes as before.
- The benchmark `headers` checks before it times that its 2,000 headers
  connect, so a change that made them fail cannot look fast. It also times
  `connectBlock` of one header with and without a known anchor.
- CI runs through the workflow that the Haskell packages of jprupp share in
  [jprupp/tools](https://github.com/jprupp/tools), with the check of
  `stack.yaml` for local paths (`check-stack-paths`) and the cache of the
  Nix build kept per release of nixpkgs.
- `scripts/format` and `scripts/release` are gone: `haskell-format` and
  `haskell-release`, from jprupp/tools, replace them. `haskell-release`
  builds and tests before it tags and uploads.
- `scripts/dev`, the fast loop of work on the code, is gone too:
  `haskell-dev`, from jprupp/tools, replaces it, with the same three
  commands, `build`, `test` and `docs`. What it needs to know about this
  package, the slow spec modules, is in the new `haskell-dev.toml`.
- The PSBT scripts under `scripts/` are tests of the suite now, written in
  Haskell, and `scripts/` is gone. They run against Bitcoin Core 32.1 on
  regtest, in a rootless Podman container that
  [podman-test](https://github.com/jprupp/podman-test) starts for each group
  of tests, and they need no Bitcoin Core, `bitcoin-cli` or `jq` on the
  machine. `psbt_sign_test.sh` became the group "Bitcoin Core 32.1 accepts
  the transactions of its PSBTs that the library signs", which also checks
  that the library finalizes each PSBT into the transaction Bitcoin Core
  gives. `create_complex_psbt_data.sh` became the group "The PSBT of nine
  coins of every kind, which twelve wallets of Bitcoin Core 32.1 sign as the
  tests run", with the checks of the files of `data/`; set
  `HASKOIN_COMPLEX_PSBT` to a path to keep its PSBTs in a file of the same
  form. Without Podman these tests are pending, and say why. The test suite
  depends on podman-test, which must be on Hackage before this release.
- **`testSerial` fails for a codec that writes bytes that it does not
  read.** The identity test of a `SerialBox` read the value back and did not
  look at what was left of the bytes, so a `Serial` instance that writes a
  byte more than it reads passed. Such bytes are refused by `decodeSerial`,
  and they shift every value that follows in a stream. The test of a
  `MarshalBox` already failed for them. No type of this library was at
  fault. A program that uses `testIdentity` or `testSerial` on its own
  types may see a test fail that passed: the codec of that type then writes
  more than it reads.
- The test suite needs hspec 2.10 or later, for the functions that run the
  identity helpers apart from the suite. The library still builds with
  hspec 2.7.1.

- **`generateSharesWith` and `splitSecret` of `Haskoin.Crypto.Keys.Slip39`
  refuse a random value that is given twice.** `generateSharesWith` takes
  the random values of a SLIP-39 split from its caller, one `SplitRandom`
  for each split of the scheme. The random shares of a split are handed
  out as they are, to its first members. So one `SplitRandom` given to
  several splits, a mistake that compiles and gives shares that combine,
  gave the first member of every group the same share, which was also the
  share of the first group: one person then held what a threshold of
  members of that group are needed for. The same holds for a random share
  given twice to one split, and for a source of `generateSharesFrom` that
  is stuck on the same bytes. Each of them is now refused: "Two of the
  random values are equal: each one must be drawn on its own". Values that
  are drawn at random have at least 96 bits and are never equal, so no
  honest caller is refused. The check cannot tell a value that is not
  random, such as zeros, from one that is. The documentation of
  `SplitRandom` and of `generateSharesWith` now says what the values must
  be: uniform, secret, drawn independently, and used for one split only.
  It said only "with the random values given".

### Fixed

- **A Taproot input of another party no longer makes `signPsbt` or
  `finalizePsbt` refuse the whole PSBT.** The parties of a transaction fill
  a PSBT in turn, and each signs its own inputs. `signPsbt` already left
  alone an input for which the signer holds no key, except a Taproot one:
  it applied every check of a Taproot input before it knew whether the
  signer held a key of it. A wallet could then not sign its own input:
  - **While another input had no coin yet.** A Taproot signature commits to
    the coin of every input, and the signer refused the PSBT as soon as one
    Taproot input had its coin, with "a Taproot signature needs the output
    every input spends". It now signs the inputs that it can, and leaves
    every Taproot input as it is until every input has its coin, as Bitcoin
    Core does. That holds for a Taproot coin of the signer too: a caller
    that relied on the refusal now finds that input without a signature.
  - **Beside a Taproot input with an entry that the library cannot use:** an
    internal key, a derivation record or a control block whose 32 bytes are
    no point of the curve, or a leaf script that is not a list of opcodes.
    `decodePsbt` reads these, as Bitcoin Core 32.1 does, and Bitcoin Core
    signs the other inputs. The signer now passes over such an entry: it
    gives no key, and the other entries of the input are still signed.
  - **Beside a Taproot input whose internal key does not give its coin.**
    The signer refused the PSBT with "the internal key and the Merkle root
    do not give the output key of the coin". It now adds no key path
    signature to such an input, and signs the others. Bitcoin Core does not
    refuse such a PSBT either. When it holds the internal key it adds a
    signature that verifies for no coin, which the signer does not copy:
    BIP 174 has a signer make only valid signatures.

  No BIP says what a signer does with a Taproot input that it cannot sign,
  so `signPsbt` now does as Bitcoin Core does: only the sighash type refuses
  the PSBT.

  `finalizePsbt` had the same fault. It now passes over a leaf script that
  it cannot read, and a script path signature under 32 bytes that are no
  point. It leaves as it is a Taproot coin whose output key is no point,
  which it refused with "the coin is not a Taproot output". It also leaves
  as it is a signed Taproot input while another input has no coin, as
  Bitcoin Core does: the signature cannot be verified yet, so the input is
  not ready. It used to refuse the PSBT with "a Taproot signature needs the
  output every input spends", and a caller that relied on that refusal now
  finds the input not final. A sighash type that the signer does not accept
  still refuses the whole PSBT, on any input that has its coin, as BIP 174
  asks of a signer and as Bitcoin Core does.
- **`finalizePsbt` wants one leaf version in a leaf script entry of a
  Taproot input.** The entry names the leaf version twice: in its value,
  and in its control block, which is the one a spend takes. When the two
  differed, the signer signed the leaf of the value, and the finalizer
  wrote a witness that spends the leaf of the control block: a leaf that
  nodes do not relay, or one that is not in the tree. BIP 371 defines the
  entry with one leaf version, and Bitcoin Core writes the same version in
  both places. The finalizer now leaves not final an input whose signed
  leaf names two, as Bitcoin Core does. The signer signs the leaf of the
  value, as Bitcoin Core does.
- **Two rules of the Taproot signer of `signPsbt` have a test now.** No
  code changed for them: a key that a `Signer` gives is used only when it is
  the key that was asked for, on the key path and on a leaf, and a leaf
  that is a single key check is signed only when its leaf version is 0xc0.
- **`signPsbt` and `finalizePsbt` no longer take time that grows with the
  square of the size of a Taproot input.** One input of a PSBT can hold any
  number of leaf scripts, derivation records and script path signatures.
  For each leaf script, the signer went through every record of the input,
  and the finalizer through every signature. An input with 1024 leaf
  scripts and 8192 records, a PSBT of 730 kB, took `signPsbt` 50 seconds,
  and an input with 4000 leaf scripts and 4000 signatures, a PSBT of one
  megabyte, took `finalizePsbt` 4 seconds: four times as long, or more, for
  twice the size. Whoever writes a PSBT can make such an input at no cost.
  It needs no valid signature, and the signer need not hold a key of it. A
  program that signs or finalizes a PSBT from another party could be made
  to stall. Both functions now find the record of a key and the signature
  of a leaf by a lookup, and take 0.10 and 0.05 seconds for these two
  inputs. The signer also went through the leaves that a record lists once
  for each place of a leaf script in the tree, which was a second product
  of two numbers: 1.5 seconds for one leaf at 4000 places and a record of
  32,000 leaves, and now 0.3 seconds. The signatures and the final
  witnesses are the same as before.
- **`verifyStdTx`, `judgeInputs`, `signTx`, `signPsbt` and `finalizePsbt` no
  longer hash the whole transaction again for each Taproot input.** The
  digest of a Taproot signature commits to hashes over all the inputs and
  all the outputs of the transaction. These functions computed them again
  for every input, so a transaction with twice as many Taproot inputs took
  four times as long. They now compute them once for a transaction, as
  Bitcoin Core does, with the new `taprootTxHashes`. The seconds for a
  transaction of 2000 Taproot inputs, and of 5000:

  | Function       | 2000, before | 2000, now | 5000, before | 5000, now |
  |----------------|--------------|-----------|--------------|-----------|
  | `verifyStdTx`  | 1.22         | 0.09      | 7.8          | 0.54      |
  | `judgeInputs`  | 1.23         | 0.10      | 8.0          | 0.46      |
  | `signTx`       | 1.34         | 0.19      | 7.9          | 0.74      |
  | `signPsbt`     | 1.35         | 0.17      | 7.5          | 0.45      |
  | `finalizePsbt` | 1.22         | 0.06      | 7.7          | 0.15      |

  `judgeInputs` needs no valid signature to do that work, so a server that
  judges transactions from the network paid it for whoever asked: 0.93
  seconds for a transaction of 1739 inputs, the most that 400,000 weight
  units hold, and now 0.08 seconds. In a PSBT the cost was also inside one
  input: a signer that held the keys of 1024 leaves of one input computed
  1024 digests, 0.71 seconds in a transaction of 2000 inputs and now 0.12
  seconds. The digests, the signatures and the answers are the same as
  before. The documentation of the verifier said that its time did not grow
  with the square of the number of inputs, which was not true of Taproot
  inputs.
- **The digest of a Taproot input signed with `SIGHASH_ANYONECANPAY` has a
  test of its sequence number now.** No code changed for it. That digest
  commits to the sequence number of its own input, and every such input of
  the BIP 341 vector has the sequence number 0xffffffff, so a digest that
  always held that number passed the tests. The new test states the two
  digests of a transaction that Bitcoin Core 32.1 relayed and mined on
  regtest, whose inputs have the sequence numbers 0xfffffffe and
  0xfffffffd.
- **`verifyStdTx`, `judgeInputs`, `signTx`, `signPsbt` and `finalizePsbt` no
  longer hash the whole transaction again for each SegWit version 0 input,
  nor for each input on Bitcoin Cash.** The digest of BIP 143, which those
  inputs use, holds three hashes over all the inputs and all the outputs of
  the transaction. These functions computed them again for every input, so
  a transaction with twice as many inputs took four times as long. They now
  compute them once for a transaction, as Bitcoin Core and Bitcoin Cash
  Node do, with the new `txSigHashes`. The seconds for a transaction of
  2000 inputs, and of 5000:

  | Function and coins          | 2000, before | 2000, now | 5000, before | 5000, now |
  |-----------------------------|--------------|-----------|--------------|-----------|
  | `verifyStdTx`, P2WPKH       | 0.56         | 0.06      | 3.3          | 0.14      |
  | `judgeInputs`, P2WPKH       | 0.57         | 0.06      | 3.5          | 0.14      |
  | `signTx`, P2WPKH            | 0.61         | 0.07      | 3.7          | 0.18      |
  | `signPsbt`, P2WPKH          | 0.62         | 0.11      | 3.4          | 0.29      |
  | `finalizePsbt`, P2WPKH      | 0.56         | 0.06      | 3.4          | 0.15      |
  | `verifyStdTx`, Bitcoin Cash | 0.56         | 0.06      | 3.3          | 0.14      |
  | `judgeInputs`, Bitcoin Cash | 0.59         | 0.06      | 3.4          | 0.14      |
  | `signTx`, Bitcoin Cash      | 0.60         | 0.08      | 3.8          | 0.20      |

  `judgeInputs` needs no valid signature to do that work, so a server that
  judges transactions from the network paid it for whoever asked. The
  digests, the signatures and the answers are the same as before. A legacy
  input of Bitcoin is not faster: its digest hashes a copy of the whole
  transaction by its design, in Bitcoin Core too.
- **`verifyStdTx`, `judgeInputs` and `signTx` no longer walk the lists of a
  transaction up to each input.** The verifier and `judgeInputs` read the
  input script, the witness and the coin of an input by its index in
  constant time. `signTx` signs each input on its own input script and
  witness stack, and puts the transaction together once. This is for an
  input of any kind: on a transaction of 5000 Taproot inputs, `verifyStdTx`
  goes from 0.54 to 0.14 seconds, `judgeInputs` from 0.46 to 0.16 and
  `signTx` from 0.74 to 0.34. The signed transactions, the answers and the
  error messages are the same as before.
- **`mergeTxs` no longer hashes the whole transaction again for each input
  on Bitcoin Cash, and no longer walks the lists of the transactions up to
  each input.** It merged each input with `txSigHash`, which on a network
  with a fork id computed the three hashes of BIP 143 again at each call,
  and it read and wrote each input by its place in the lists. It now takes
  the hashes once (`txSigHashes`), merges each input on its own input
  scripts, and puts the transaction together once. The seconds for a
  transaction of 2000 inputs, and of 5000, that two cosigners each signed
  in a copy, for coins of the P2SH multisig 2 of 3:

  | Network and hash type            | 2000, before | 2000, now | 5000, before | 5000, now |
  |----------------------------------|--------------|-----------|--------------|-----------|
  | Bitcoin Cash, `SIGHASH_ALL`      | 0.95         | 0.19      | 5.5          | 0.49      |
  | Bitcoin, `SIGHASH_ALL`           | 2.3          | 2.1       | 14.8         | 13.1      |
  | Bitcoin, with `ANYONECANPAY`     | 0.43         | 0.22      | 2.4          | 0.58      |

  On Bitcoin Cash the time now grows with the size of the transaction. On
  Bitcoin the digest of a legacy input hashes a copy of the whole
  transaction by its design, in Bitcoin Core too. That is most of the time
  of a merge there, so `mergeTxs` gains little on Bitcoin, unless the
  signatures are `ANYONECANPAY`. A transaction that nodes relay holds about
  340 such inputs: for 250 of them the merge goes from 0.035 to 0.023
  seconds on Bitcoin Cash, and stays at 0.06 on Bitcoin. The merged
  transactions and the error messages are the same as before, and
  `mergeTxInput` keeps its type and its results. The coins are best given
  in the order of the inputs: each input still looks for its coin from the
  start of the list.
- **The text, the order and the append of a derivation path take time by
  the length of the path, and no longer by the square of it.** A path holds
  its last step outermost, and three functions walked the earlier steps
  again at each step: `pathToStr` copied their text, `compare` tested them
  for equality and then compared them, and `++/` built the rest of its
  second path again. A path with twice as many steps took four times as
  long. Every text form of a path goes through `pathToStr`: the `Show` and
  JSON instances of `DerivPath`, `HardPath`, `SoftPath` and `ParsedPath`,
  and the `Show` of the `Derivation` and `TapDerivation` records of a PSBT.
  A path can be of any length: `parsePath`, the JSON and binary decoders
  and the derivation records of a PSBT read one of any number of steps, as
  Bitcoin Core does. So a program that shows a path that it was given, for
  example in an error message about a PSBT, could be held by a small file:
  a record of 16000 steps is a PSBT of 64 KB. Each of the three functions
  now walks a path once. The seconds on the release build, by the number
  of steps, for paths whose indices have one digit:

  | Function         | 4000, before | 16000, before | 32000, before | 32000, now  | 1000000, now |
  |------------------|--------------|---------------|---------------|-------------|--------------|
  | `pathToStr`      | 0.14         | 2.8           | 12.5          | 0.004       | 0.13         |
  | `compare`, twice | 0.045        | 0.45          | 1.7           | under 0.001 | 0.008        |
  | `++/`            | 0.035        | 0.70          | 2.9           | 0.004       | 0.18         |

  The texts, the order and the appended paths are the same as before. A
  shorter path sorts first, then the first step that differs decides, a
  soft step before a hardened one: the order of the index lists of
  `pathToList`. That order had tests that a wrong `compare` could pass:
  the fixed cases used `<`, which calls `compare` with its arguments
  exchanged, and two random paths share no step. It is now stated with
  `compare` in both directions on fixed pairs, and on random pairs that
  differ in one step. `++/` has a test with a hardened step in its second
  path.
- **`judgeInputs` verifies a multisig of Bitcoin Cash with Schnorr signatures
  whose field of bits is the byte 0x81.** That is two signatures of eight
  keys, by the first key and the last. The field of bits takes the place of
  the empty item of a multisig, and every block wants the shortest push of
  it, which for the byte 0x81 is the opcode `OP_1NEGATE`. `judgeInputs` read
  `OP_1` to `OP_16` there and not `OP_1NEGATE`, so it answered
  `InputUndecided` for a spend that Bitcoin Cash Node 29.2.0 takes. It now
  answers `InputVerified`. The second reading of an input script now reads
  every push opcode (`pushOpData`), `OP_0` too. So the spend of a key hash
  coin with `OP_0` or `OP_1NEGATE` where the key goes is `InputForged`, as
  it was already for `OP_1` to `OP_16` and for any other item that is not
  the key: no key hashes to the hash that the coin names but its own. It was
  `InputUndecided`.
- **The README said that `verifyStdTx` checks signatures "by the rules that
  nodes relay by".** It does not: it answers `True` for some inputs that a
  block may hold and nodes do not relay, a SegWit input signed with an
  uncompressed key, a Taproot input with an annex and, on Bitcoin, an input
  script with a longer push. It answers `False` for others, such as a high
  S. The README now says so under "Security notes", and so do the comments
  of `verifyStdTx` and `verifyStdInput`, which also name the key in the
  hybrid form among the inputs that are refused. The functions did not
  change with that correction. They changed later in this version: see
  "no longer verify an input that a block may hold" above.
- **On Bitcoin Cash, an ECDSA signature whose DER form is 64 bytes is no
  longer read as an ECDSA signature.** On Bitcoin Cash a signature of 64
  bytes before its hash type byte is a Schnorr signature, whatever its
  bytes. Bitcoin Cash Node 29.2.0 verifies it as one in `OP_CHECKSIG`, where
  it fails, and takes no signature of that length in a multisig without a
  field of bits. It refuses the transaction both times
  ("mandatory-script-verify-flag-failed") and drops the peer that sent it. A
  valid ECDSA signature of that length exists: its r and s take 29 bytes
  each, and a computer makes one in a minute, with a key of its own.
  `verifyStdInput` and `verifyStdTx` said `True` for an input signed with
  one, and `judgeInputs` said `InputVerified`.

  On a network with a fork id, `decodeTxSig` now refuses a signature of 64
  bytes: "Non-canonical signature: a signature of 64 bytes is a Schnorr
  signature on this network". So do the binary and JSON forms of
  `TxSignature`, and `decodeInput` does not read an input that has one.
  `verifyStdInput` and `verifyStdTx` answer `False`. `judgeInputs` reads the
  signature as a Schnorr signature, which does not verify: `InputForged` for
  a coin of one key and the hash type "all", `InputUndecided` for a multisig.
  Blocks of Bitcoin Cash before May 2019 could hold such a signature, and
  `decodeInput` no longer reads its input. Nothing changes on Bitcoin, where
  it is an ordinary signature: Bitcoin Core 32.1 put one in a block on
  regtest, and the library verifies it.

  The new `isCashSchnorrLength` is the test of that length, to check with
  `isCanonicalHalfOrder` on a signature read by `decodeStrictSig`. The
  signer uses it too. `makeSignature`, and so `signInput`, `signTx` and
  `signPsbt`, said that they refuse what a node would refuse, and could
  hand out such a signature on Bitcoin Cash, once in 2^49 by the
  specification. They now fail with "makeSignature: the signature is 64
  bytes long, which this network reads as a Schnorr signature: change the
  transaction and sign again". The nonce is that of RFC 6979, so the same
  transaction gives the same signature again. `encodeTxSig` still writes
  such a value when a caller builds one.
- **On Bitcoin Cash, the verifiers no longer verify an input in an encoding
  that no block of Bitcoin Cash holds.** Bitcoin Cash applies to every block
  three rules of encoding that Bitcoin applies only to the transactions it
  relays: the S of an ECDSA signature is low (`LOW_S`), a key is compressed
  or uncompressed (`STRICTENC`), and an input script pushes each item by the
  shortest push that holds it (`MINIMALDATA`). They are among the
  `MANDATORY_SCRIPT_VERIFY_FLAGS` of Bitcoin Cash Node 29.2.0, which refuses
  a transaction that breaks one ("mandatory-script-verify-flag-failed") and
  drops the peer that sent it. The library applied them as Bitcoin does:
  - `judgeInputs` said `InputVerified` for a valid ECDSA signature whose S
    was replaced by the order of the curve less S. Anyone can change a
    signature seen on the network that way, without a key.
  - `judgeInputs` said `InputVerified` for the spend of a coin locked to the
    hash of a key in the hybrid form, 65 bytes that start with 0x06 or 0x07.
    Whoever makes the coin chooses the key, so anyone could make one.
  - `verifyStdInput` and `verifyStdTx` said `True`, and `judgeInputs` said
    `InputVerified`, for an input script that pushes a signature, a key or a
    redeem script by `OP_PUSHDATA1`, `2` or `4` where a shorter push holds
    it. `judgeInputs` said so too when the signature is a Schnorr signature,
    when the coin holds tokens, and when the field of bits of a multisig
    with Schnorr signatures is pushed as data in place of its opcode. Anyone
    can change the pushes of an input seen on the network, without a key.

  A caller that sends a transaction to its peers when every input is
  `InputVerified` sent these, and each node of Bitcoin Cash then closed its
  connection. On a network with a fork id the answers are now `False` and
  `InputUndecided`, also when the signature does not verify. An input in
  the encoding that every wallet makes is verified as before. Nothing
  changes on Bitcoin with this entry: there a block may hold the three
  forms, and a high S and a hybrid key were `InputUndecided` already. A
  longer push is no longer verified on Bitcoin either: see "no longer
  verify an input that a block may hold" above.
- **The documentation of `isCanonicalHalfOrder`, `decodeStrictSig`,
  `verifyHashSig` and `decodePubKey` gave the rules of Bitcoin as the rules
  of consensus.** A low S and the form of a key are rules of the relay
  policy on Bitcoin and consensus rules on Bitcoin Cash. Each comment now
  says what holds on each chain, and that of `verifyHashSig` says that a
  signature with a high S verifies. To verify a signature of Bitcoin Cash
  with these functions, check `isCanonicalHalfOrder` too, and read the key
  with `decodePubKey` and not with `importPubKey`. The README says so under
  "Bitcoin Cash". The functions themselves did not change.
- **`decodeOutput` no longer reads a multisig script whose keys are pushed
  by `OP_PUSHDATA1`, `2` or `4`, and the signers and verifiers no longer
  sign or verify the spend of such a coin over another script.** The
  signature of a multisig input covers the bytes of the script of its coin.
  `decodeOutput` read such a script as the same `PayMulSig` as the script
  with direct pushes, and a `ScriptOutput` does not keep the form of a
  push. So `signTx`, `signPsbt`, `verifyStdInput`, `verifyStdTx` and
  `judgeInputs` took the digest on what `encodeOutput` writes, the script
  with direct pushes, which is not the script of the coin:
  - `signTx` and `signPsbt` signed a bare coin of this kind with a
    signature that does not open it, and `verifyStdTx` and `judgeInputs`
    answered `True` and `InputVerified` for that spend. Bitcoin Core 32.1
    refuses it in a block.
  - On Bitcoin Cash every push must be the shortest one, in a block too,
    so such a coin can never be spent. `judgeInputs` said `InputVerified`
    for its spend, with ECDSA signatures or with Schnorr signatures, bare
    or locked to the hash of the script. Bitcoin Cash Node 29.2.0 drops
    the peer that sends that transaction. Whoever makes the coin chooses
    its script, so anyone could make one.
  - With one more input that spends such a coin, the Taproot signature of
    `signTx` did not verify on a node, and `verifyStdInput` refused the
    one that does: the Taproot digest covers the script of every coin
    spent.
  - `finalizePsbt` refused a whole PSBT for a signature of Bitcoin Core on
    such a coin ("does not verify"), and `signPsbt` refused one for a coin
    locked to the hash of such a script ("the redeem script does not hash
    to the coin"), which was not true.

  Now `decodeOutput`, and so `decodeSerial` and `parseJSON` of a
  `ScriptOutput`, answer `Left` for such a script, as for any script that
  is no standard output: a `PayMulSig` stands for one script, the one
  `encodeOutput` writes. `judgeInputs` answers `InputUndecided`, and
  `signPsbt` and `finalizePsbt` leave the input as it is. This is stricter
  than `decodescript` of Bitcoin Core, which calls the script `multisig`,
  and the same as Bitcoin Cash Node. A multisig with direct pushes, which
  is what every wallet makes, is read, signed and verified as before. The
  library cannot sign the spend of such a coin: on Bitcoin a block may
  hold that spend, and nodes do not relay it.
- **`judgeInputs` no longer says `InputVerified` for a witness key hash
  nested in a script hash whose program is pushed by `OP_PUSHDATA1`, `2` or
  `4`.** BIP 141 wants the input script to be exactly the push of the
  program, Bitcoin Core takes the shortest push only, and no block holds
  another form. `verifyStdInput` refused the three forms already.
  `judgeInputs` reads an input that `verifyStdInput` refuses a second time,
  to tell a forged input from one it cannot judge, and that reading took a
  push of any form. The signature then verified, because the BIP 143 digest
  does not cover the input script. Anyone can make such a copy of a valid
  spend, without a key. The answer is now `InputUndecided`, also when the
  signature does not verify.
- **On a network without a fork id, `judgeInputs` says `InputVerified` only
  where `verifyStdInput` says `True`.** The second reading takes more than a
  node does, so there it now only tells `InputForged` from `InputUndecided`.
  This changes the answer for an input that a block may hold and that nodes
  do not relay, when its signature verifies: a signature with a high S and a
  hybrid key were `InputVerified` and are `InputUndecided`. A caller that
  sends a transaction to its peers only when every input is `InputVerified`
  no longer sends those. On Bitcoin Cash nothing changed: the second reading
  still verifies what `verifyStdInput` does not read there, Schnorr
  signatures and coins that hold tokens.
- **`verifyStdInput`, `verifyStdTx` and `judgeInputs` no longer verify the
  spend of a Taproot multisig leaf of more than 999 keys.** No block holds
  such a spend. The stack holds at most 1000 items after each opcode (BIP
  342): the witness puts an item there for each key, and the script starts
  with the push of a key on top of them. So 999 keys is the most, the limit
  of `multi_a` in BIP 387 and `MAX_PUBKEYS_PER_MULTI_A` of Bitcoin Core. The
  three functions answered `True`, `True` and `InputVerified` for a leaf of
  1000 keys or more when its signatures verified, and Bitcoin Core 32.1
  refuses that spend in its mempool and in a block ("Stack size limit
  exceeded"). Whoever makes the coin chooses the leaf, so anyone could
  make such a transaction. The answers are now `False`, `False` and
  `InputUndecided`. A leaf of 999 keys or fewer is verified as before.
- **`verifyStdInput`, `verifyStdTx` and `judgeInputs` no longer verify a
  pay-to-witness-script-hash multisig input whose witness script is not the
  script the coin commits to.** A multisig script can be written with each
  key after `OP_PUSHDATA1`, `2` or `4`: the same keys, other bytes, another
  hash. BIP 141 wants the hash of the witness script to be the witness
  program, so no block holds a spend with such a copy of the script.
  `decodeWitnessInput` read the copy as the same `PayMulSig`, and the
  verifiers then took the hash and the digest on what `encodeOutput` writes
  for that value, which is the script of the coin. So they answered `True`,
  `True` and `InputVerified`, for the native form and for the form nested
  in a script hash, where Bitcoin Core 32.1 refuses the spend in its mempool
  and in a block ("Witness program hash mismatch"). Anyone can make such a
  copy of a spend, without a key: the witness is not part of the
  transaction id, and the signatures stay as they are. `decodeWitnessInput`
  now refuses a witness script that `encodeOutput` would write back as other
  bytes, as `decodeInput` does for a redeem script since 1.6.0, and the
  three answers are `False`, `False` and `InputUndecided`. A coin that does
  commit to such a script was not verified before and is not now: a block
  may hold its spend, and nodes do not relay it.

- **`combineShares` and `combineMnemonics` of `Haskoin.Crypto.Keys.Slip39`
  refuse more than 256 shares, before any other work.** A backup has at
  most 16 groups of 16 members, so a longer list rebuilds nothing. It was
  refused for another reason, but only after its shares were put in groups
  in time that grew with the square of their number: 6.7 seconds for 32,000
  copies of one share in a build without optimisation, which are 4 MB of
  text, and four times as long for twice as many. `combineMnemonics` also
  read every mnemonic first. Both now count their input before anything
  else, and answer "There are 32000 shares, but a backup has at most 256"
  in the time it takes to walk the list. The shares of a group are also
  gathered in time by their number. No answer changes for 256 shares or
  fewer.

- **`cash32decodeType` of `Haskoin.Address.CashAddr` refuses a string that
  is too long before any other work.** No valid string has more than 112
  characters after its colon, since the largest hash that a version byte
  can name is 64 bytes. A longer one was refused too, but only after its
  data was turned into bytes through a list: one megabyte of text with a
  valid checksum took a second in a build without optimisation and held
  564 MB. The function now reads the last 113 characters and refuses the
  string if the colon is not among them, in a time that does not depend on
  its length. `cashAddrDecode`, `cashToAddr` and `textToAddr` already had
  that bound. This one is for a program that reads a CashAddr under
  another prefix than those of the library, which is what the function is
  exported for. The prefix keeps no limit, as in the specification, and
  costs about a dozen bytes for each character. No answer changes.
- **`bech32Encode` of `Haskoin.Address.Bech32` checks the length first.**
  It built the whole string, then refused it if it had more than 90
  characters: a million words took a third of a second in a build without
  optimisation and held 178 MB. It now counts the words up to the first one
  that does not fit, so a list that is too long is not read to its end. No
  answer changes. `segwitEncode` checked the witness program before the
  call, so no address function of the library was open to it.

## [2.0.1] - 2026-11-18

### Fixed

- **`connectBlocks` is fast on Bitcoin Cash again.** It searched for the
  aserti3-2d anchor block for every header: a binary search over the whole
  chain with a median time past at each step, about 1,500 reads at height
  100,000 (this entry said "some hundreds" until a review counted them). A node
  syncing Bitcoin Cash headers from a database took about 10 ms per header,
  20 seconds for each `headers` message of 2,000. The anchor of a block is
  also the anchor of all its descendants, so `connectBlocks` now finds it once
  for a run of headers. The new benchmark `headers` connects 2,000 headers on
  top of 100,000 in memory: 4.7 s before, 72 ms after, at `-O1`.

### Added

- `nextWorkRequiredWith`: `nextWorkRequired` with the anchor block of the
  parent already found, for callers that connect many headers.

## [2.0.0] - 2026-11-15

This release breaks backwards compatibility on purpose: the secp256k1 context
is gone from the whole API.

### Changed

- **No function takes a `Ctx` any more.** secp256k1-haskell 3.0.0 creates and
  randomizes one context inside the library, on first use, and shares it
  between all threads. Every function of Haskoin Core that took a `Ctx` lost
  that argument and kept the order of the others: `derivePublicKey key`,
  `pubKeyAddr public`, `outputAddress net output`, `signTx net tx inputs keys`,
  `signPsbt net (keySigner key) psbt`, and so on through keys, addresses,
  scripts, transactions, PSBT, Taproot and the bloom filter. The generators of
  `Haskoin.Util.Arbitrary` lost it as well.
- **`PublicKey`, `Sig`, `ScriptOutput` and `XOnlyPubKey` are ordinary `Serial`,
  `Binary`, `Serialize`, `ToJSON` and `FromJSON` instances**, like `Tx` and
  `OutPoint`, instead of `Marshal Ctx` and `MarshalJSON Ctx` instances.
  `SigInput` is a `ToJSON` and `FromJSON` instance instead of a
  `MarshalJSON Ctx` one. The bytes and the JSON are the same as before.
- **`XPubKey`, `TxSignature` and `ScriptInput` take a `Network`** where they
  took a `(Network, Ctx)` pair: `marshal net xpub`, `unmarshalValue net value`.
  The bytes and the JSON are the same as before.
- Requires secp256k1-haskell 3.0. With it, `show` of a `SecKey` prints
  `SecKey <redacted>` and is no longer the inverse of `read`. `PrivateKey` and
  `XPrvKey` already hid their secret.
- **Transactions, blocks, headers, outpoints and addresses are written and
  read through cereal several times faster, and hashed in half the time.**
  No byte and no error message changed, and no exported name.

  The serializers are written for any monad, and GHC already compiled them
  for the monads of cereal: they did not run through a class dictionary.
  The time went into those monads themselves. Cereal writes through a
  builder, one closure for each field, into a first buffer of 4 kB that it
  then copies, and reads through continuations. A transaction of 387 bytes
  cost 10.7 kB of memory to write and 7.2 kB to read. A hash cost more
  memory than time: the pure interface of crypton allocated 1.5 kB for each
  round of SHA-256.

  The `Serialize` instances of `Tx`, `TxIn`, `BlockHeader` and `Block` now
  run the same serializers on a buffer directly, with the new module
  `Haskoin.Util.Direct`: once to count the bytes, once to write them into a
  buffer of that length, and to read, at a position in the bytes at hand.
  Those of `TxOut`, `OutPoint` and `Address` read that way, and still write
  through the builder, which is cheaper for two or three fields.
  `encodeSerial`, `decodeSerial`, `decodeTx`, `txHash`, `txWitnessHash`,
  `nosigTxHash`, `headerHash`, `txWeight` and `txVirtualSize` use the module
  too, and so do `getMessage` and `putMessage` for the payload of a `block`
  or a `tx` message. `txWeight` counts and writes nothing. `sha256` and
  `doubleSHA256` call the C code of crypton on memory that they hold for the
  call. A hash is read with one copy where it took two.

  What did not change: the `Serial` instances, so `runPutS . serialize` and
  `runGetS deserialize` cost about what they did, and the `Binary`
  instances. Binary reads a transaction in under half the time all the
  same: the helpers that read a list are now `INLINEABLE`, and for binary
  they had been running through a class dictionary. Use `encodeSerial` and
  `decodeSerial`, or cereal, where speed matters. `encode` of cereal still
  allocates its buffer of 4 kB, about 200 ns, before the first byte:
  `encodeSerial` does not, and is ten times as fast as `encode` for a value
  of a few bytes.

  One thing is slower. When bytes do not parse, they are read twice:
  directly, and then by cereal, which reports the error. The one case that
  was measured is a script that does not parse, in the table of
  `scriptToAddressBS` below: it takes a sixth longer than it did.

  The timings are from the benchmark of this package, built with GHC 9.12.4
  on an AMD Ryzen 9 3900X at `-O1` and at `-O2`, before this change and
  after it. Each is the lower of two runs, in nanoseconds. A timing moves by
  about a tenth from one run to the next. The memory is what one call
  allocates at `-O2`, which does not move, and is about the same at `-O1`.

  | ns | before `-O1` | now `-O1` | before `-O2` | now `-O2` | allocated before | now |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | `encode` of a SegWit transaction of 387 bytes | 1,640 | 503 | 1,580 | 521 | 11 kB | 5.5 kB |
  | `decode` of it | 1,050 | 520 | 1,030 | 422 | 7.2 kB | 2.2 kB |
  | `encodeSerial` of it | 1,630 | 189 | 1,640 | 181 | 11 kB | 502 B |
  | `decodeSerial` of it | 1,060 | 507 | 1,100 | 410 | 7.2 kB | 2.1 kB |
  | `runPutS . serialize` of it | 1,640 | 1,530 | 1,650 | 1,550 | 11 kB | 10 kB |
  | `runGetS deserialize` of it | 1,060 | 966 | 1,030 | 984 | 7.2 kB | 6.7 kB |
  | `encode` of it through binary | 1,600 | 1,510 | 1,700 | 1,560 | 11 kB | 10 kB |
  | `decode` of it through binary | 1,700 | 745 | 1,630 | 579 | 6.4 kB | 3.7 kB |
  | `encode` of a block of 3,000 transactions, 1.1 MB | 5,287,000 | 520,000 | 5,026,000 | 496,000 | 20.1 MB | 1.2 MB |
  | `decode` of it | 5,073,000 | 1,984,000 | 5,793,000 | 1,619,000 | 21.7 MB | 6.7 MB |
  | `getMessage` of it, checksum included | 8,945,000 | 5,834,000 | 9,233,000 | 5,663,000 | 22.9 MB | 8.2 MB |
  | `putMessage` of it, checksum included | 9,048,000 | 4,395,000 | 8,778,000 | 4,837,000 | 21.4 MB | 2.4 MB |
  | `txHash` of the SegWit transaction | 2,960 | 1,060 | 2,870 | 1,070 | 11 kB | 712 B |
  | `txWitnessHash` of it | 4,370 | 1,950 | 4,380 | 1,960 | 14 kB | 927 B |
  | `txWeight` of it | 2,730 | 85 | 2,740 | 75 | 19 kB | 0 B |
  | `txHash` of the 3,000 transactions | 10,477,000 | 3,909,000 | 10,916,000 | 4,113,000 | 35.0 MB | 2.5 MB |
  | `headerHash` | 1,910 | 811 | 1,930 | 817 | 8.5 kB | 600 B |
  | `doubleSHA256` of 387 bytes | 2,430 | 1,680 | 2,520 | 1,690 | 3.4 kB | 433 B |
  | `decode` of an `OutPoint` | 59 | 26 | 55 | 18 | 407 B | 151 B |
  | `encodeSerial` of an `OutPoint` | 236 | 24 | 256 | 21 | 4.7 kB | 119 B |
  | `decodeSerial` of an `OutPoint` | 69 | 11 | 63 | 11 | 431 B | 87 B |
  | `decode` of a `TxHash` | 42 | 20 | 38 | 17 | 279 B | 135 B |
  | `encodeSerial` of a `TxHash` | 235 | 26 | 208 | 20 | 4.6 kB | 95 B |
  | `decode` of a `BlockHeader` | 122 | 42 | 120 | 38 | 911 B | 303 B |
  | `decode` of a P2WSH `Address` | 59 | 25 | 56 | 20 | 431 B | 159 B |

- Requires bytestring 0.11 or later, for the layout of a `ByteString` that
  `Haskoin.Util.Direct` reads.

### Added

- `Haskoin.Util.Direct`, the module behind the entry above, for the types of
  other packages. `encodeDirect`, `decodeDirect` and `sizeDirect` take a
  serializer written for any `MonadPut` or `MonadGet` and give what
  `runPutS` and `runGetS` give, or the length of it. `putDirect` and
  `getDirect` do the same inside cereal, for the `put` and `get` of a
  `Serialize` instance. `putShortBytes` and `getShortBytes` write and read a
  short byte string with one copy. When bytes do not parse, the parser runs
  again through cereal, which reports the error: a failure costs a little
  more than it did, and its message is the same. `import Haskoin` does not
  bring the module in.
- The `Serial` methods of the types above, and of `VarInt`, `Script`,
  `ScriptOp`, `ScriptOutput`, `PublicKey`, `Sig` and `XOnlyPubKey`, are
  `INLINEABLE`, and so are the helpers `putList`, `getList`, `putMaybe`,
  `getMaybe`, `putLengthBytes`, `getLengthBytes`, `putIntMap`, `getIntMap`,
  `putInteger`, `getInteger` and the `VarInt` ones. A package that writes its
  own records with them can have GHC compile the lot for
  `Haskoin.Util.Direct`.
- The group `serial` of the benchmark suite, which times all of this and
  shows the memory that each call allocates.
- `encodeSerial` and `decodeSerial` in `Haskoin.Util.Marshal`, for the types
  that are now `Serial`. `encodeSerial` gives the bytes of
  `runPutS . serialize`. `decodeSerial` reads a value from bytes that hold
  it and nothing else, and fails on bytes left over, as `unmarshal` did for
  these types. Plain `runGetS deserialize` accepts a value followed by junk.
- A benchmark suite, `bench/Bench.hs`, run with `stack bench`. It times hex,
  `scriptToAddressBS`, the text of an address, the JSON of a transaction and
  Base58, most of them next to a copy of what 1.6.0 did, and prints the ratio.
  The README says how to run it at `-O1` and at `-O2`. CI compiles it. Every
  timing in this entry comes from it.

### Fixed

A [report on 1.6.4](https://gist.github.com/tzwierzbicki/90c429e2fb829777cac7e5f27b07a601)
compared it with 1.6.0. It found that 1.6.3 and 1.6.4, two releases made for
speed, had made some paths slower, and that figures in this file did not hold.
Its main findings were reproduced on another machine, and they are fixed
here. The entries of 1.6.3 and 1.6.4 below are corrected, each with a note
that says what was changed.

The timings below are from an AMD Ryzen 9 3900X with GHC 9.12.4. Versions
1.6.0 and 1.6.4 were built from their tags and this one from its source, each
at `-O1` and at `-O2`, and all ran the same benchmark. `-O1` is the level the
package is built at unless the user asks for another. Each figure is the lower
of two runs. A timing moves by about a tenth from one run to the next, so a
difference smaller than that between two columns means nothing.

- **`hexBuilder` and `hexEncoding` are as fast as in 1.6.0 again.** They are
  `lazyByteStringHex` of bytestring, as they were. Version 1.6.4 wrote chunks
  of 256 bytes and more with a loop of its own, into a new string that it then
  gave to the builder. The builder already looks its digits up in a table and
  writes them straight into its buffer, so the loop only added work: 1.6 times
  the time on a megabyte at `-O2`, and 5.3 times at `-O1`.

  | `hexBuilder`, µs | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | 32 bytes | 0.24 | 0.30 | 0.22 | 0.23 | 0.28 | 0.21 |
  | 250 bytes | 0.47 | 0.52 | 0.47 | 0.42 | 0.54 | 0.41 |
  | 1,000 bytes | 1.03 | 3.63 | 0.98 | 1.01 | 1.46 | 1.01 |
  | 1,000,000 bytes | 548 | 2,888 | 523 | 529 | 832 | 558 |
  | 1,000,000 bytes, in the chunks of `runPutL` | 529 | 2,859 | 550 | 548 | 852 | 574 |
  | 1,000,000 bytes, in chunks of 100 | 728 | 1,251 | 786 | 712 | 1,261 | 721 |

- **The JSON of a transaction is faster than in 1.6.0.** Version 1.6.4 was
  slower than 1.6.0 for a SegWit transaction, and at `-O1` for one with long
  multisig inputs. The loss came from `hexEncoding` and is gone. The gain of
  1.6.4 on hashes is kept.

  | `toEncoding`, µs | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | legacy transaction, 2 inputs, 2 outputs | 4.15 | 3.87 | 3.21 | 3.90 | 3.60 | 3.30 |
  | SegWit transaction, 2 inputs, 2 outputs | 4.25 | 4.89 | 3.43 | 4.22 | 4.66 | 3.45 |
  | 2 multisig inputs of 254 and 296 bytes | 4.37 | 5.21 | 3.56 | 4.43 | 4.20 | 3.58 |
  | 100 inputs, 100 outputs | 151 | 137 | 104 | 141 | 127 | 106 |
  | `TxHash` | 0.51 | 0.32 | 0.23 | 0.50 | 0.26 | 0.23 |
  | `BlockHeader` | 1.53 | 1.20 | 1.07 | 1.47 | 1.03 | 1.10 |

- **`encodeHex`, `encodeHexBytes`, `encodeHexLazy`, `encodeHexReversed` and
  the JSON of a hash are about as fast at `-O1` as at `-O2`.** The loop of 1.6.4
  kept its table of digits in a `ByteString`. GHC found where the table was
  once, before the loop, only at `-O2`. At `-O1` it looked again for every
  byte, and `encodeHex` was slower than the base16 it had replaced. The loop
  now writes each pair of digits with `word8HexFixed` of bytestring, whose
  table is a literal. No compiler option is needed to get this speed.

  | ns | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | `encodeHex`, 32 bytes | 132 | 143 | 67 | 123 | 74 | 58 |
  | `encodeHex`, 250 bytes | 663 | 859 | 289 | 653 | 358 | 275 |
  | `encodeHex`, 1,000 bytes | 2,378 | 3,223 | 873 | 2,441 | 1,178 | 856 |
  | `encodeHex`, 1,000,000 bytes | 2,289,110 | 3,064,763 | 701,903 | 2,362,564 | 992,927 | 699,730 |
  | `txHashToHex` | 415 | 149 | 65 | 379 | 73 | 59 |

- **`scriptToAddressBS` is faster than 1.6.0 for every script.** Versions
  1.6.3 and 1.6.4 read the four usual kinds by their bytes and were much
  faster for them, but took nearly twice as long as 1.6.0 for every other
  script: Taproot, `OP_RETURN`, and all that has no address. Removing the
  context, earlier in this release, had brought those back to the time of
  1.6.0. That time was itself long, because the parser ran through a class
  dictionary. `decodeSerial` is now inlined where it is called, so the parser
  that GHC compiled for the type is the one that runs, and it reads the
  script where it is, with `Haskoin.Util.Direct`, instead of through the
  continuations of cereal. A Taproot output takes a tenth of the time it took
  in 1.6.0, and an eighteenth of the time it took in 1.6.4. A script that
  does not parse is read twice, directly and then by cereal for the text of
  the error, and takes a sixth longer than cereal alone took. The answers
  are the same, and so is the text of every `Left`.

  | `scriptToAddressBS`, ns | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | P2PKH | 1,613 | 66 | 27 | 1,549 | 67 | 25 |
  | P2SH | 1,111 | 68 | 28 | 1,105 | 70 | 25 |
  | P2WPKH | 934 | 70 | 31 | 892 | 75 | 29 |
  | P2WSH | 936 | 59 | 18 | 892 | 64 | 17 |
  | Taproot | 901 | 1,595 | 86 | 868 | 1,585 | 82 |
  | witness version 2, 20 bytes | 914 | 1,581 | 85 | 872 | 1,521 | 82 |
  | `OP_RETURN`, 20 bytes | 940 | 1,635 | 136 | 920 | 1,576 | 128 |
  | `OP_RETURN`, 80 bytes | 973 | 1,797 | 127 | 963 | 1,649 | 118 |
  | P2SH32 on Bitcoin Cash | 1,152 | 1,826 | 80 | 1,110 | 1,786 | 72 |
  | P2WPKH form on Bitcoin Cash | 983 | 1,695 | 113 | 960 | 1,613 | 109 |
  | empty script | 776 | 979 | 668 | 782 | 929 | 713 |
  | non-standard script | 2,390 | 3,259 | 1,119 | 2,352 | 3,174 | 1,122 |
  | pay to public key | 5,253 | 6,178 | 4,248 | 5,133 | 5,958 | 4,320 |
  | multisig 2 of 3 | 14,869 | 16,663 | 13,069 | 14,762 | 15,898 | 13,364 |

- **`encodeBase58` is faster than 1.6.0 at every length.** The limbs of 1.6.3
  were faster for an address and slower than 1.6.0 from about 500 bytes up.
  The bytes are now read into one number eight at a time, and the number is
  divided by 58^10, the largest power of 58 that fits in a machine word, so
  that each division of the big number gives ten digits. Nothing in Bitcoin
  encodes more than the 82 bytes of an extended key, so the long lengths
  matter only to a caller with data of its own.

  | `encodeBase58`, µs | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | 25 bytes | 4.31 | 1.61 | 1.49 | 3.91 | 1.57 | 1.45 |
  | 82 bytes | 15.88 | 8.00 | 5.12 | 14.70 | 7.82 | 5.09 |
  | 2,000 bytes | 1,687 | 2,623 | 216 | 1,679 | 2,598 | 209 |
  | 20,000 bytes | 144,478 | 264,988 | 11,462 | 132,856 | 255,077 | 11,387 |

### Removed

- `Ctx`, `withContext`, `createContext`, `randomizeContext` and
  `cloneContext`, which `Haskoin.Crypto` and `Haskoin` re-exported from
  secp256k1-haskell.
- `prepareContext` from `Haskoin.Util.Helpers`.
- The `Marshal Ctx` and `MarshalJSON Ctx` instances, and the `Show Ctx`
  instance of `Haskoin.Util.Arbitrary.Util`.

### Migrating

- Delete `withContext $ \ctx ->` or `createContext` at the start of the
  program, and delete the `ctx` argument at every call.
- Replace the marshalling calls that took a context:

  | Before                    | After                      |
  | ------------------------- | -------------------------- |
  | `marshal ctx x`           | `encodeSerial x`           |
  | `unmarshal ctx bytes`     | `decodeSerial bytes`       |
  | `marshalPut ctx x`        | `serialize x`              |
  | `marshalGet ctx`          | `deserialize`              |
  | `marshalValue ctx x`      | `toJSON x`                 |
  | `marshalEncoding ctx x`   | `toEncoding x`             |
  | `unmarshalValue ctx v`    | `parseJSON v`              |
  | `marshalJSON ctx x`       | `Data.Aeson.encode x`      |
  | `unmarshalJSON ctx json`  | `Data.Aeson.decode json`   |
  | `marshal (net, ctx) x`    | `marshal net x`            |
  | `unmarshalValue (net, ctx) v` | `unmarshalValue net v` |

- A type of your own that held a `Ctx` to encode a key can now derive or write
  plain `Serial` and `ToJSON` instances.
- In `stack.yaml`, name `haskoin-core-2.0.0` and `secp256k1-haskell-3.0.0`.

## [1.6.4] - 2026-11-14

### Changed

- **`encodeHex` and `encodeHexLazy` are faster when the package is built
  with `-O2`, and `hexBuilder` and `hexEncoding` are slower.** The four
  functions look up the two digits of each byte in a table. On a 250-byte
  transaction at `-O2`, `encodeHex` takes 358 ns where base16, which it used
  before, took 653. At `-O1`, the level the package is built at by default,
  it takes 859 ns where base16 took 663: it is slower. `hexBuilder` and
  `hexEncoding` use the same loop for chunks of 256 bytes and more, and are
  slower than the builder of bytestring that they used before, at every
  size: on a megabyte, 832 µs against 529 at `-O2`, and 2,888 µs against 548
  at `-O1`. Shorter chunks are still written by the builder's own hex.
  Version 2.0.0 fixes both.
- **Hashes of blocks and transactions are written faster**, straight from
  their bytes, without serializing and reversing them first. `txHashToHex`
  takes 73 ns where it took 379 at `-O2`, and 149 ns where it took 415 at
  `-O1`. The JSON encoding of a `TxHash`, run to bytes, takes 0.26 µs where
  it took 0.50 at `-O2`, and 0.32 µs where it took 0.51 at `-O1`.
  `blockHashToHex` and the hashes in a block header gain too.

*Corrected on 2026-11-15, after the report cited under 2.0.0. This entry
first said that hex was "four times as fast as base16" on a 250-byte
transaction, that on a megabyte `hexBuilder` was "1.5 times as fast as the
builder of bytestring", and that hashes were written "five times as fast in
JSON: 78 ns where it took 390". The second was wrong at both levels of
optimisation. The first is 1.8 times at `-O2` and a loss at `-O1`. The third
is right for `txHashToHex` at `-O2`; in JSON a hash is written twice as fast
at `-O2` and 1.6 times as fast at `-O1`. The figures above are from the
benchmark suite of 2.0.0, on the machine named there.*

### Added

- `encodeHexBytes`, the hex of bytes as the bytes of its digits.
- `encodeHexReversed` and `hexEncodingReversed`, the hex of bytes in
  reverse order, as hashes are shown, as text and as JSON.

## [1.6.3] - 2026-11-14

### Changed

- **Writing and reading addresses is faster**, for servers that show an
  address for every input and output. Measured on 20,000 addresses:
  - `scriptToAddressBS` tells the four standard kinds of output by their
    bytes, without parsing the script: 3 ms where it took 33, and the
    same answers as the parser for any script, which the tests check.
  - `encodeBase58` divides by 58^5 in machine words instead of building an
    `Integer`, and `checkSum32` reads its four bytes directly: Base58Check
    addresses take 60 ms where they took 81.
  - `toBase32` reads five bits at a time from the bytes, and the Bech32
    checksum has no lists: SegWit addresses take 50 ms where they took 81.

*Corrected on 2026-11-15, after the report cited under 2.0.0. The three
figures above held, in proportion, when measured again with the benchmark
suite of 2.0.0, at `-O1` and at `-O2`. But this entry left out two losses,
which 2.0.0 fixes:*

- *`scriptToAddressBS` got slower for every script that is not one of the
  four kinds, such as a Taproot output or an `OP_RETURN`. A Taproot output
  takes 1,595 ns where 1.6.2 took 944, at `-O1`.*
- *`encodeBase58` got slower for long input. At 2,000 bytes it takes 2.6 ms
  where 1.6.2 took 0.7, and it is slower than 1.6.0 from about 500 bytes up.
  Nothing in Bitcoin is that long.*

## [1.6.2] - 2026-11-12

### Added

- `judgeInputs` says of each input of a transaction whether its
  signature verifies, is forged, or cannot be told without running a
  script (`InputVerdict`). `verifyStdTx` answers no both for a forged
  signature and for a script it does not read; to refuse a transaction
  before sending it, the two have to be told apart. "Forged" is said only
  of a coin locked to one key, spent with the items such a coin takes and
  a hash type of all.
- `verifyCashSchnorr` verifies a Schnorr signature of Bitcoin Cash, which
  is not the one of BIP 340 and has no function in libsecp256k1. It is
  held to the test vectors of Bitcoin Cash Node.
- `splitTokenPrefix` takes the token prefix off the script of an output of
  Bitcoin Cash, and `txSigHashCashToken` is the digest of a coin that holds
  tokens. `judgeInputs` uses both, and reads Schnorr signatures, so it
  verifies inputs on Bitcoin Cash that `verifyStdInput` does not. The
  tests hold it to two transactions signed by Bitcoin Cash Node 29.2.0,
  one of them spending tokens.
- `judgeInputs` verifies a multisig of Bitcoin Cash signed with Schnorr
  signatures, where a field of bits in place of the empty first item says
  which keys signed, as `OP_CHECKMULTISIG` of Bitcoin Cash Node reads it.
- `verifyStdInput`, `verifyStdTx` and `judgeInputs` verify the multisig
  of Taproot: a script path whose leaf is `multi_a` of the output
  descriptors, with `OP_CHECKSIGADD`.

### Changed

- `stack.yaml` builds against secp256k1-haskell 2.0.1. The README's Stack
  example names that version and the current haskoin-core release. The
  package and its bounds are unchanged.
- The README shows a badge with the status of CI on `master`.
- The Nix CI job deletes Stack's cached Setup programs before building. One
  restored from an older nixos-unstable cache was linked against Nix store
  paths missing on the runner, and the build failed with "posix_spawnp: does
  not exist".

## [1.6.1] - 2026-11-06

### Changed

- `encodeBase58`, `encodeBase58Check`, `cashAddrEncode`, `cash32encode` and `cash32encodeType`, and with them `addrToText` and the JSON form of addresses, are faster. Base58 divides its big integer by 58^10 instead of once per digit and builds its bytes directly instead of a `String`. CashAddr looks its characters up in a `ByteString` instead of with `(!!)` on a `String`, converts to five-bit groups without lists, and unrolls the generators of its checksum. A P2PKH address takes 1.1 µs instead of 5.6 µs in CashAddr and 4.3 µs instead of 5.9 µs in Base58. The output is the same: 120,061 encodings of random payloads are byte for byte the same before and after.

## [1.6.0] - 2026-11-06

### Added

- `Haskoin.Crypto.Keys.Slip39`: Shamir's secret-sharing for mnemonic codes, SLIP-0039, as a standalone module. `generateMnemonics` splits a master secret, encrypted with a passphrase, into share mnemonics under a two-level scheme of groups and members, and `combineMnemonics` rebuilds it from a threshold of them. `generateShares` and `generateMnemonics` draw their random bytes from the operating system, through `getEntropy` of the entropy package; `generateSharesFrom` takes the source of random bytes as an argument, and `generateSharesWith` the identifier and the random values themselves, so that a split can be reproduced. `encodeShare` and `decodeShare` read and write one share, with its checksum, padding and ranges checked as the specification requires; a share has at most 1023 words, the length the checksum covers, which is a value of 1270 bytes. `encryptMasterSecret` and `decryptMasterSecret` are the passphrase step, and both refuse a passphrase outside printable ASCII, as the specification requires; `decryptMasterSecretBytes` takes the passphrase as unchecked bytes, to recover shares of software that allowed other characters. `splitSecret`, `recoverSecret` and `interpolate` are the sharing over GF(256), and `rs1024Checksum` the checksum. No error text and no `Show` instance holds a word or a value of a share: an unknown word is named by its position. The 45 vectors of the reference implementation, a share set of Sparrow's library, and split cases with fixed random values made by an independent Python implementation of the specification, `test/Haskoin/Crypto/Keys/slip39_verify.py`, check it. The word list is `data/slip39_wordlist.txt`, the file of the specification, and its SHA-256 is checked.
- `tryDerivePath` and `tryDerivePubPath` in `Haskoin.Crypto.Keys.Extended` derive along a path and return an error value when the path cannot be followed. Use them for a path that comes from outside, such as the path of a PSBT record. `derivePath` and `derivePubPath` throw `DerivationException` in that case, as before.
- `maxRedeemScriptSize` (520) and `maxWitnessScriptSize` (10,000) in `Haskoin.Script.Standard` are the largest scripts that a pay-to-script-hash and a pay-to-witness-script-hash output can commit to and still be spent: `MAX_SCRIPT_ELEMENT_SIZE` and `MAX_SCRIPT_SIZE` of Bitcoin Core. `p2shScriptHash` and `p2wshScriptHash` give the hash of a script for those outputs, and fail above the limit.
- `p2shP2wpkhAddr` in `Haskoin.Address` is the P2SH-P2WPKH address of a public key hash.
- `SigHashFlag` has a `Bounded` instance.
- `decodeTx` in `Haskoin.Transaction.Common` reads a transaction from bytes that hold the transaction and nothing else, as `DecodeHexTx` requires in Bitcoin Core. `deserialize` reads a transaction from the front of a longer input, as a block needs it to, and does not notice bytes that follow. Use `decodeTx` for a transaction that arrives on its own.
- `dustThreshold` in `Haskoin.Transaction.Builder` gives the amount below which nodes do not relay an output of a kind, as `GetDustThreshold` computes it in Bitcoin Core at the default dust relay fee: 546 satoshi for pay-to-public-key-hash, 294 for pay-to-witness-public-key-hash, 330 for pay-to-witness-script-hash and Taproot. `chooseCoins` can return a change below it, and its documentation now says to leave such a change to the fee.
- `maxStandardTxWeight` (400,000) in `Haskoin.Transaction.Builder` is the weight above which nodes do not relay a transaction: `MAX_STANDARD_TX_WEIGHT` of Bitcoin Core, and the 100,000 bytes of `MAX_STANDARD_TX_SIZE` of Bitcoin Cash Node.
- `data/core_signed_txs.json` holds 97 transactions that Bitcoin Core 32.1 signed on regtest, one for each of 16 kinds of coin and each hash type. The tests verify them with `verifyStdTx`, so that the verifier is checked against signatures the library did not make.
- `arbitraryKeyPairC` generates a key pair in compressed form.
- `maxPayloadSize` in `Haskoin.Network.Message` gives the largest payload a message of a command may have on a network, and `getMessage` applies it. On Bitcoin Cash every message but `block`, `cmpctblock` and `blocktxn` is limited to 2 MiB, the new `maxProtocolMessageSize` of `Network`, as `CMessageHeader::IsOversized` does in Bitcoin Cash Node. The limit was 64 MB for every message, and one 33.5 MB `getblocktxn` took 19 seconds and 5.7 GiB to parse. A node should use `maxPayloadSize` on the message header before it buffers a payload.
- `getCompactBlock`, `getGetBlockTxn` and `getBlockTxn` in `Haskoin.Network.CompactBlock` read the compact block messages of a network. On Bitcoin a transaction position above 65535, the new `maxCompactBlockIndex` of `Network`, fails the parse, and so does a compact block of more than 65535 transactions, as in BIP 152 and Bitcoin Core. Bitcoin Cash keeps 32 bits, as Bitcoin Cash Node. `getMessage` uses them.
- `getNetworkTx` in `Haskoin.Network.Data` reads a transaction as a peer of the network sends it: without the SegWit format on a network that has no SegWit. `getMessage` uses it for `tx`, `block`, `blocktxn` and `cmpctblock`.
- `minimumChainWork` in `Network` is the `nMinimumChainWork` of Bitcoin Core 32.1 and of Bitcoin Cash Node. Once the best block has that work, `connectBlock` and `connectBlocks` refuse a new header whose chain has less, which bounds cheap forks from far below the tip. A node that is still syncing below that work is not protected by this.
- `getVarIntListMax`, and the limits `maxInvSize` (50000), `maxAddrSize` (1000), `maxHeadersSize` (2000), `maxLocatorSize` (101) and `maxFilterHashes` (2000) in `Haskoin.Network.Common`. The parsers of `inv`, `getdata`, `addr`, `addrv2`, `headers`, `getheaders`, `getblocks` and `cfheaders` fail above them, as soon as the count is read.
- `extractIndexedMatches` and `merkleBlockIndexedTxs` in `Haskoin.Block.Merkle` give the position of each matching transaction of a partial Merkle tree. `maxMerkleFlagBits` is the number of flag bits a valid proof can use.
- `leafHashBytes` in `Haskoin.Transaction.Taproot` is the tapleaf hash of a script given as bytes, for a script that is not a list of opcodes. `checkTapTree` tells whether every leaf of a script tree can be spent: it fails for a node deeper than 128, which no control block can prove, and for a leaf version that is odd or is `0x50`. Run it on a tree before you give out its address. `scriptPathScriptBytes` gives the script bytes of a script path spend as they are in the witness. `taprootSignature` builds a `TaprootSignature` and fails for a hash type that Taproot does not define.
- `data/taproot_mainnet_spends.json` holds 24 Taproot script path spends from Bitcoin mainnet blocks 840000 and 900000, with scripts of 34 to 635 bytes. The tests check that each one is read and that its script and control block commit to the output key of the coin it spends.
- `requirePreviousTx` on a PSBT `Signer`. With it, the signer refuses a SegWit version 0 coin that is known from its witness output only, since the amount of such a coin is a claim of whoever wrote the PSBT (CVE-2020-14199). `keySigner` and `xPrvSigner` set it.
- `inputCoins` and `psbtFee`: the coin of each PSBT input with whether it comes from the previous transaction, and the fee when every coin does.
- `psbtPartialTransaction`: the transaction of a PSBT that is still being signed.
- `data/psbt_complex_core32.json`: nine coins of every kind, signed by Bitcoin Core 32.1 without finalizing.

### Changed

- `unmarshal` and `unmarshalLazy` fail when bytes are left over after the value. They used to read a value from the start of the input and ignore the rest, so two different byte strings could read as the same public key, signature or extended key. Code that reads a value from the start of a longer stream must run `marshalGet` itself.
- The binary form of `XPubKey` holds a compressed public key in exactly 33 bytes, as BIP 32 defines it and as `xPubImport` already required. A key in the 65-byte form used to be read.
- `decodeStrictSig`, and with it the binary and JSON forms of `Sig`, apply the encoding rule of BIP 66 and nothing more. A signature with a high S value is now read. Low S is a relay rule of Bitcoin Core (`SCRIPT_VERIFY_LOW_S`), not a consensus rule of Bitcoin, and its blocks hold signatures with a high S. On Bitcoin Cash it is a consensus rule. `isCanonicalHalfOrder` tests the relay rule. The form of a transaction signature, `TxSignature`, still applies it. The signers make low-S signatures, as before.
- `makeXPrvKey` throws `DerivationException` for a seed that is not 16 to 64 bytes long, the range that BIP 32 gives and that Bitcoin Core enforces. A seed of any length used to give a master key, the empty string included, and anyone can compute the keys of such a wallet. A wallet that was made from a seed of another length can still be opened without this function: its master key is `XPrvKey 0 "00000000" 0 chain key`, where `key` and `chain` are the two halves of `hmac512 "Bitcoin seed" seed`.
- `applyPath` returns `Left` for a path that leads below depth 255, which no key can have. It used to throw `DerivationException`, although its type promises an error value.
- The path constructors `:|` and `:/` throw `DerivationException` for an index of 2^31 or more. Such a path could be built before, but its text and binary forms did not read back to the same path, and deriving along it threw. The two constructors are now pattern synonyms. Code that builds and matches paths with them compiles as before.
- `fromMiniKey` requires a mini key to start with the letter `S` and to hold only characters of the Base58 alphabet, as the format defines. One arbitrary string of 22 or 30 characters in 256 used to be read as a private key.
- `getInteger` reads only the encoding that `putInteger` writes: a tag byte of 0 or 1, a sign byte of 0x01 or 0xff, and the shortest bytes that hold the number. Several other byte strings used to read as the same number. Data written by `putInteger` reads as before. The reader also takes close to linear time now. A number of 400 KB used to take 54 seconds.
- `getIntMap` refuses keys that are not in ascending order, which is how `putIntMap` writes them. A key given twice used to be read, and its second element silently replaced the first.
- `convertBits` returns `Nothing` for a width that is zero or negative, where it used to loop forever, and for a digit that does not fit the width it is converted from, whose high bits it used to drop.
- `bech32Encode` returns `Nothing` for a five-bit word above 31. It used to raise an array index error.
- The JSON parser of `Sig` no longer copies the text it refuses into its error message.
- `data/key_io_valid.json` and `data/key_io_invalid.json` are the files of Bitcoin Core 32.1, with its Bech32m and testnet4 vectors. The tests run every vector through `textToAddr` and `fromWif`, as `key_io_tests.cpp` does.
- `payToScriptAddress`, `payToWitnessScriptAddress` and `payToNestedScriptAddress` return `Either String Address`, and `toP2SH` and `toP2WSH` return `Either String ScriptOutput`. They fail for a redeem script above 520 bytes and for a witness script above 10,000 bytes. A pay-to-script-hash redeem script is a push of the spending input, and consensus limits a push to 520 bytes, so coins sent to the hash of a longer script can never be spent. `payToScriptAddress` used to give an address for a multisig of 16 to 20 compressed keys (547 to 684 bytes), or of 8 or more uncompressed keys, and Bitcoin Core rejects every spend of such a coin with "Push value size limit exceeded". Fifteen compressed keys fit, and twenty still fit a pay-to-witness-script-hash output. These functions also return the failure of `encodeOutput` for a multisig that no script can express, where `payToScriptAddress` used to raise an `error` call.
- `deriveMSAddr` and `derivePathMSAddr` return `Either String (Address, RedeemScript)`, and `deriveMSAddrs` and `derivePathMSAddrs` return `Either String` of their list. They fail for more than 15 keys, whose address would be unspendable as described above, and for a number of required signatures that is not between 1 and the number of keys, which used to raise an `error` call when the address was forced. Coins that were sent to an address these functions gave for 16 to 20 keys are lost: no spend of them is valid.
- `scriptToAddress`, `scriptToAddressBS` and `outputAddress` take the `Network` as their first argument and give an address only for an output kind that the network has. A witness program has no address on Bitcoin Cash, and a 256-bit script hash (`OP_HASH256 <32 bytes> OP_EQUAL`) has none on Bitcoin, where Bitcoin Core reports that script as non-standard. Without the network these functions returned an address that has no text form on the chain it came from, and the JSON encoder of `Address` throws for such an address. One such output is in Bitcoin block 211997 (transaction `a4bfa8ab6435ae5f25dae9d89e4eb67dfa94283ca751f393c1ddc5a837bbc31b`, output 0), so an indexer that encoded the addresses of outputs failed on that transaction. Every address these functions return now has a text form on the network.
- `decodeInput` only reads a pay-to-script-hash input whose redeem script is in the form `encodeOutput` writes. A multisig redeem script whose keys are pushed with `OP_PUSHDATA1` used to decode, and `inputAddress` then gave the hash of the re-encoded script, an address that never held the coin. Such an input now fails to decode, so `inputAddress` is always the hash of the redeem script bytes of the input, and encoding a decoded input never rewrites its redeem script. Spending such a script breaks the `MINIMALDATA` rule of the relay policy, so standard transactions are not affected.
- `decodeInput` reads a `NestedWitnessInput` only when the witness program is a direct push, as BIP 141 requires ("the scriptSig must be exactly a push of the BIP16 redeemScript"). A program pushed with `OP_PUSHDATA1` used to decode, although such an input is invalid by consensus.
- `inputAddress` gives no address for a redeem script above 520 bytes.
- `txSigHashForkId` writes the hash type as four bytes on a network without a fork id, as `SignatureHash` of Bitcoin Core does for a SegWit input. It used to keep the low byte only, while `txSigHash` wrote all four. Nothing changes for a hash type that fits in one byte, which is every hash type a signature can carry.
- `cashAddrDecode`, and with it `textToAddr` and the JSON parser of `Address` on Bitcoin Cash networks, refuse a string longer than the prefix of the network, the colon and 112 characters before any other work. No valid address is longer, since the largest hash of the format is 64 bytes. A string of 1 MB used to take 1.5 seconds and several hundred megabytes of memory, and now takes less than a millisecond.
- `cash32decode` and `cash32decodeType` refuse a prefix that is not made of letters only, as the decoder of Bitcoin Cash Node does. A digit or a second colon in the prefix used to be read.
- `cash32encode` returns `Maybe Cash32`. It fails for a prefix that is empty or not made of ASCII letters, and it writes an uppercase prefix in lowercase. It used to write strings that `cash32decode` refuses: with an empty prefix, a digit, a colon, or a prefix of another case than the data.
- The `Read` instance of `Address` goes through `witnessAddress` and `cashAddress` for the two generic kinds. The derived instance read a witness version above 16, a program of any length and a CashAddr type above 15, which no other function builds.
- `enumFrom`, `enumFromTo`, `enumFromThen`, `enumFromThenTo`, `succ` and `pred` of `SigHashFlag` walk the five flags in the order of their constructors. `[SIGHASH_ALL ..]` and `succ SIGHASH_SINGLE` used to raise "Not a valid sighash flag", because the values of the flags are not consecutive.
- The generators `arbitraryMulSigSHInput`, `arbitraryMulSigSHInputC`, `arbitraryMulSigSHInputFull` and `arbitraryMulSigSHInputFullC` draw a redeem script of at most 520 bytes. More than half of the inputs they drew could not exist. `arbitraryP2SHMSParam`, `arbitraryP2SHMSParamC`, `arbitraryP2SHMSOutput` and `arbitraryP2SHMSOutputC` are the new generators behind them. `arbitrarySHSigInput` and `arbitraryPartialTxs` use at most 7 keys for the same reason.
- `arbitraryScriptOutput` draws a 256-bit script hash output on networks that have CashAddr, and `arbitraryScriptInput` draws a nested witness input only on networks that have SegWit. `arbitraryBitcoinAddress` draws a Taproot address one time in six, through the new `arbitraryTaprootAddress`, and `arbitraryBitcoinCashAddress` a payable token-aware address one time in five, through the new `arbitraryTokenAddress`.
- `makeSignature`, and with it `signTx`, `signInput`, `signNestedWitnessTx` and `signPsbt`, refuse a hash type that no node accepts, with the reason: one that is not `SIGHASH_ALL`, `SIGHASH_NONE` or `SIGHASH_SINGLE` with or without `SIGHASH_ANYONECANPAY` (the test of `IsDefinedHashtypeSignature` in Bitcoin Core), the fork id flag on a network without a fork id, and a value that does not fit in the one byte a signature carries. On Bitcoin Cash this refuses `SIGHASH_UTXOS` (0x20), whose digest the library does not compute. The types 0x00, 0x04, 0x21, 0x41 and 0x80 used to be signed, and the result was a transaction that nodes do not relay. A type with upper bytes set, such as 0x101, gave a signature that does not verify. `signTx` still signs `SIGHASH_NONE` and `SIGHASH_SINGLE` when the `SigInput` asks for them: check the hash type of a `SigInput` that comes from someone else.
- `makeSignature` refuses a pay-to-script-hash coin without its redeem script, with a redeem script above 520 bytes, or with one that does not hash to the coin, and the same for a pay-to-witness-script-hash coin and its witness script, above 10,000 bytes. It used to sign whatever script it was given, and the output script itself when it was given none. Such a signature spends nothing.
- `makeSignature` refuses a SegWit coin, and `signTx` a Taproot coin, on a network without SegWit. `signTx bch` used to return a transaction with a witness, which no Bitcoin Cash node reads.
- `signTx`, `signNestedWitnessTx` and `sigKeys` refuse to sign a SegWit version 0 coin with an uncompressed key, whether the coin pays to the hash of the key or to a witness script that holds it. Nodes do not relay such a spend (`SCRIPT_VERIFY_WITNESS_PUBKEYTYPE` in Bitcoin Core), so the transaction they returned could not be broadcast. A block may still hold the spend. To make it on purpose, call `signInput` with the `PrivateKey` in its uncompressed form.
- `signInput` and `signNestedInput` refuse a key that is not a key of the coin: the key of a pay-to-public-key coin, the key whose hash the coin pays to, or a key of its multisig. They used to return an input that no node accepts.
- `signTaprootInput` refuses a secret key whose x-only public key is not the output key of the coin, and a spent output that is not a Taproot output. Passing the internal key in place of its tweak used to give a signature that does not verify.
- `verifyStdInput` and `verifyStdTx` require a multisig input to hold exactly as many signatures as its script requires, and no other item. `OP_CHECKMULTISIG` takes that many items as signatures, and the item below them must be empty (BIP 147), so no block can contain an input with an item after its signatures or with an empty item among them. They used to answer `True` for both, in bare, pay-to-script-hash and pay-to-witness-script-hash form. An empty item before the signatures is refused too: nodes do not relay it, and in a witness it is invalid.
- `verifyStdTx` refuses a transaction in which two inputs spend the same outpoint, as `CheckTransaction` does in Bitcoin Core (`bad-txns-inputs-duplicate`).
- `verifyStdInput` and `verifyStdTx` refuse a SegWit or Taproot input on a network without SegWit, and compare the input script of a nested SegWit input with the push of its program byte for byte.
- `verifyStdTx` looks up the coins once for the whole transaction. It used to walk the list of coins for every input, and to rebuild the list of spent outputs for every Taproot input, so its time grew with the cube of the number of Taproot inputs: 400 of them took 1.6 s and now take 0.14 s.
- `signTx` derives the public keys of its secret keys once for the whole transaction, not once per input. 400 Taproot inputs with 400 keys took 11.7 s and now take 0.2 s.
- `guessTxFee` returns `Either String Word64`. It fails when the fee does not fit in 64 bits, where it used to wrap around: 192 bytes at 2^58 satoshi per byte gave a fee of 0. It also fails for a kind of input or output that cannot exist, such as `InputMulSig 16 16`, whose redeem script would be 547 bytes, or a multisig of 3 of 2.
- `chooseCoins` and `chooseCoinsSink` add amounts as unbounded integers. A target near 2^64 used to wrap around with its fee, so that a coin of 1,000 satoshi "covered" a target of 2^64 - 101. They fail for a kind of input or output that cannot exist, and they stop with an error when the transaction would weigh more than `maxStandardTxWeight`. They keep the sums of the selection as coins are added: selecting 1,400 coins took 0.11 s and now takes under a millisecond.
- `greedyAddSink` adds amounts as unbounded integers as well. `chooseCoinsSink` no longer uses it.
- `mergeTxs` and `mergeTxInput` keep the witness of the transaction. They used to remove it, so a SegWit input that was signed before the multisig signers took their copies lost its signature. `mergeTxs` now answers "Transactions do not match" for copies whose witnesses differ, since it does not merge witnesses. `mergeTxInput` returns `Left` for an input index that one of the transactions does not have. It used to raise an error.
- `hasWitness` looks only at the stacks of the inputs. A witness item in a stack beyond the inputs used to turn the witness format on, which gave bytes with the marker and no witness item, a wrong weight and a wrong witness transaction id. Neither Bitcoin Core nor this library reads those bytes.
- The JSON form of `Tx` requires one witness stack per input, or none.
- `buildAddrTx` refuses an amount above the `maxSatoshi` of the network, as `createrawtransaction` refuses an amount out of range in Bitcoin Core.
- The generators of `Haskoin.Util.Arbitrary.Transaction` draw compressed keys for SegWit signing data, a pay-to-script-hash multisig `InputKind` of at most 15 keys, SegWit and Taproot signing data only on networks that have SegWit, and amounts of which a third are below 10,000 satoshi.
- `fromMnemonic` and `mnemonicToSeed` no longer put words of the sentence or checksum values into their error text. An unknown word is named by its position, as in `fromMnemonic: words 3 and 7 are not in the list`, and a failed checksum is `fromMnemonic: checksum failed`. A sentence typed in capitals used to be echoed whole, and the text of a `Left` ends up in logs.
- `fromMnemonic` and `mnemonicToSeed` do a bounded amount of work on text from an untrusted source. The sentence is split into words before anything is normalised, and a word longer than the eight letters of the longest list word is refused as it is. `mnemonicToSeed` refuses a passphrase whose NFKD form would hold more than 30 combining characters in a row, the limit of the Stream-Safe Text Format of Unicode (UAX #15), which no real text passes. 32 KB of combining characters used to take half a minute, and the time grew with the square of the length. Every sentence and passphrase that was accepted before, other than such a passphrase, gives the same seed. This adds a direct dependency on `unicode-data`, which `unicode-transforms` already used.
- The parser of `MerkleBlock` refuses more hashes than transactions and more flag bytes than the tree can use, before it reads them. A `merkleblock` message used to cost about 95 bytes of memory per flag byte, 1.5 GB for a 16 MB message. Proofs that verify are not affected.
- An empty witness item, and any empty byte string of the wire format, costs one list cell. A `tx` message with four million empty witness items kept 356 MB and now keeps 100 MB, as much as Bitcoin Core.
- `bloomRelevantUpdate` matches a transaction as BIP 37 and `IsRelevantAndUpdate` of Bitcoin Core do: by its hash, by the data of its output scripts, by the outpoints it spends and by the data of its input scripts. It only looked at outputs, so a transaction that spends a watched coin was not matched. Pay-to-pubkey and multisig outputs are told by the shape of the script, as `Solver` does, so a hybrid key or a key that is not on the curve counts. The `Ctx` argument is no longer used.
- The `version`, `timestamp` and `startHeight` fields of `Version` are `Int32`, `Int64` and `Int32`, signed as in Bitcoin Core. A peer that sent version ffffffff appeared to have version 4294967295.
- `validVersion` applies its three conditions independently, as `ContextualCheckBlockHeader` does. It accepted old block versions on networks whose activation heights are not in the order BIP 34, BIP 66, BIP 65, which are Bitcoin Cash regtest and testnet4.
- `chooseBest` keeps the first block when two have the same work, whatever their heights, as Bitcoin Core does. It preferred the higher one.
- `connectBlock` and `connectBlocks` return the stored node of a header that is already in the store, as `AcceptBlockHeader` does in Bitcoin Core. A known header at or below a checkpoint used to be refused as "Rewriting pre-checkpoint chain".
- The memory header store returns a node only for the hash that was asked for. It returned any node whose hash shared the first eight bytes.
- `calcHash` returns `Maybe Hash256` and no longer calls `error` outside the tree. `splitIn` with a length below one returns the list as one chunk and no longer loops. `Hashable BlockNode` hashes the header only, like `Eq`.
- An `addrv2` entry of the Tor v2 network is read whatever its length, since BIP 155 says to ignore such entries, and no longer fails the message. `fromNetworkAddressV2` gives `Nothing` for an IPv6 entry that holds an IPv4-mapped or an OnionCat address. `toNetworkAddressV2` gives a Tor v2 entry for an OnionCat address.
- `getMessage` checks the magic bytes before the command name.
- `bloomCreate` picks the number of hash functions with the integer division of Bitcoin Core.
- `Read MessageCommand` reads what `Show` writes for any bytes.
- `btcRegTest` has a target timespan of one day, as Bitcoin Core regtest, and `btcTest4` pins no BIP 34 block hash, as Bitcoin Core testnet4.
- The reader of `BlockNode` refuses a chain work that is negative or does not fit 256 bits.
- The generators `arbitraryMerkleBlock`, `arbitraryBlock`, `arbitraryBlockNode`, `arbitraryVarInt`, `arbitraryReject`, `arbitrarySendCompact`, `arbitraryCompactBlock` and `arbitraryBlockTxn` cover more cases, and `arbitraryNetworkTx`, `arbitraryNetworkGetBlockTxn` and `arbitraryPositionsUpTo` are new.
- A `TaprootSignature` only holds a hash type that `isTaprootSigHash` accepts. Its constructor is now a pattern that only matches. Build a value with `taprootSignature` or `decodeTaprootSig`; the fields `sig` and `hash` are read as before and cannot be updated. `encodeTaprootSig` used to cut any hash type to one byte, so `0x100` was written as a 65-byte signature ending in `00`, which BIP 341 forbids, and `0x101` as `SIGHASH_ALL`.
- `ScriptPathData` has a new last field, `opaqueScript`: the bytes of the script when they are not a list of opcodes, in which case `script` is empty. `viewTaprootWitness` now reads a script path spend whatever its script bytes are. It used to return `Nothing` for a Tapscript with an `OP_SUCCESSx` opcode followed by bytes that do not decode, and for a leaf of another version, although such spends can be valid. `verifyScriptPathData` takes the leaf hash on the script bytes of the witness, and is `False` for a proof of more than 128 hashes.
- `encodeTaprootWitness` returns `Either String WitnessStack`. It fails for an annex that is empty or does not start with `0x50`, for a proof of more than 128 hashes, and for a leaf version that is odd or is `0x50`. It used to write a witness that reads back as another spend, or that every node refuses.
- `taprootSigHash` fails for an annex that is empty or does not start with `0x50`. No node takes such an item for an annex, so no node computes that digest.
- `data/bip341.json` is the file of the BIPs repository, whose key is `fullySignedTx`.
- `Signer` has a fourth field, `requirePreviousTx`.
- `keySigner` and `xPrvSigner` refuse a SegWit version 0 coin without its previous transaction. Attach the previous transaction, or set `requirePreviousTx = False` to trust the PSBT writer.
- `psbtTransaction` refuses a PSBT with an input that is not final. Use `psbtPartialTransaction` for the old behaviour.
- `decodePsbt` refuses what Bitcoin Core refuses: a key type that is not a compact size in its shortest form, a public key that is not on the curve, a partial signature that is not in the encoding of BIP 66 with a defined sighash byte, a previous transaction that the input does not spend, and a script tree that is not whole.
- `signPsbt` and `finalizePsbt` leave alone an input whose redeem or witness script is not a standard template, instead of failing the whole PSBT.
- `signPsbt` signs only for keys that the signed script names. It adds no signature to a script-hash coin whose script is missing, and signs a Taproot leaf only when its control block commits it to the coin.
- `signPsbt` and `finalizePsbt` refuse an uncompressed key on a SegWit version 0 coin.
- `finalizePsbt` verifies only the signatures of keys the script names, against one digest per input.
- `finalizePsbt` refuses a signature that is not `SIGHASH_ALL` (`SIGHASH_DEFAULT` for Taproot) when the input names no sighash type, and leaves alone a legacy coin known from its witness output only.
- `addInput` and `addOutput` check the map they are given.
- A PSBT error names at most 40 bytes of a key.

### Fixed

- The documentation of the hardened markers, of the depth limit and of `decodeSecKey` no longer describes old behaviour of Bitcoin Core and of the secp256k1 binding. The documentation of `PrivateKey` and `XPrvKey` says that the `Show` instance of the `SecKey` inside them prints the secret.
- The documentation of `TxSignature`, `decodeTxSig` and `decodeInput` lists the rules they apply: strict DER, a low S and a defined hash type, the three signature rules of the relay policy of Bitcoin Core. A signature that only consensus accepts does not decode, so an input of an old block can fail to decode. The documentation also says that a Schnorr signature of Bitcoin Cash does not decode.
- The documentation of `decodeOutput` says that a multisig whose keys are not direct pushes, and a data carrier whose pushes are not the shortest, come back from `encodeOutput` as other bytes, and lists the scripts that the `Solver` of Bitcoin Core classifies and this function does not: a key in hybrid form or off the curve, and `OP_RETURN OP_RESERVED`.
- The documentation of `txSigHash` names `SerializeScriptCode` of Bitcoin Core for the removal of `OP_CODESEPARATOR`, and says that the pushes of the signature are not removed from the script, which `FindAndDelete` does in Bitcoin Core. The documentation of `txSigHashForkId` lists what is not supported on Bitcoin Cash: `SIGHASH_UTXOS`, coins that hold tokens, and Schnorr signatures.
- The documentation of `Address` says that a token-aware CashAddr and its plain form are different values that pay the same script, and that a value built with a constructor or read from the binary form is not checked against a network. The documentation of `textToAddr` says that white space around an address is refused and that some CashAddr kinds decode without being payable. The documentation of `addressToOutput` says that it does not know the network.
- The documentation of `maxMultisigKeys` says that 20 keys fit a bare and a pay-to-witness-script-hash multisig only.
- The documentation of `verifyStdTx` and `verifyStdInput` says what they check and what they do not: they are not a script interpreter, they never answer `True` for an input of the kinds they know that no block can contain, and they answer `False` for some inputs that a block may hold but nodes do not relay.
- The documentation of `SigInput` says that the value of a legacy coin is not committed to by its signature, so that a signer cannot check it without the previous transaction.
- The documentation of `guessTxSize` and `txVirtualSize` says that they do not count signature operations, which Bitcoin Core charges for in a transaction that is dense in them.
- The documentation of `InputKind` gives the ranges of a multisig kind, and that of `buildTx` and `buildAddrTx` says what they do not check.
- `leafHash`, and with it `mastCommitment`, `taprootOutputKey`, `taprootScriptOutput`, `getMerkleProofs` and `verifyScriptPathData`, write the script length of a Taproot leaf as a CompactSize, as BIP 341 defines the tapleaf hash and as `ComputeTapleafHash` does in Bitcoin Core. They wrote a base-128 varint, which is the same byte below 128 only. A leaf script of 128 bytes or more, such as a `multi_a` of four keys, therefore got a leaf hash, an output key and an address that no other software derives, and that leaf could not be spent. **The address of every script tree with such a leaf changes.** Trees whose leaf scripts are all shorter than 128 bytes, and outputs without a tree, are not affected. Coins at an address that version 1.5.1 or earlier made from such a tree can still move by the key path, or by the script path of a leaf shorter than 128 bytes. To rebuild the old output, put the old hash of each long leaf in the tree as a `MASTCommitment`. The old hash is the tagged hash `TapLeaf` of the leaf version, the script length as `Data.Bytes.VarInt.VarInt` of the bytes package, and the script bytes. `taprootOutputKey` and `taprootOutputSecKey` then give the old output key and the secret key of its key path, and `getMerkleProofs` gives the proofs of the short leaves. The long leaves of such an output can never be spent. The test "An output made by versions up to 1.5.1 with a leaf of 128 bytes or more" in `TaprootSpec.hs` has the code.
- `getMerkleProofs` lists the hashes of a proof from the leaf up to the root for a leaf at any depth, as BIP 341 and Bitcoin Core do. From depth 3 the order was wrong, and every node refused the control block built from it. It also hashes each subtree once instead of once per level.
- The JSON form of `XOnlyPubKey` reads the hex of 32 bytes only. It used to read the first 32 bytes of a longer value, so a 33-byte compressed key was taken for another key.
- `tapTreeLeaves` returns `Nothing` for a tree with a leaf deeper than 128, and no longer wraps the depth at 256.
- `xPrvSigner` no longer throws for a derivation path of more than 255 steps. The input stays unsigned.
- `signPsbt` signs a P2SH-P2WPKH coin by the hash of its key, without a derivation record.
- `signPsbt` and `finalizePsbt` use `SIGHASH_ALL` with the fork id flag on Bitcoin Cash when an input names no sighash type.
- `signPsbt` signs a Taproot key path when the record of the internal key lists a leaf.
- The PSBT scripts under `scripts/` run again, against Bitcoin Core 32.1.

## [1.5.1] - 2026-11-04

### Fixed

- `nextAsertWorkRequired` evaluates the aserti3-2d formula at the parent of the new block, with the parent's timestamp and height, as `GetNextASERTWorkRequired` does in Bitcoin Cash Node. It used the new block's own timestamp and height, so the bits it required were wrong for every block that did not come exactly ten minutes after its parent. The bits check that 1.5.0 added to `connectBlocks` turned this into a rejected block on Bitcoin Cash mainnet at height 975899.

## [1.5.0] - 2026-11-03

### Added

- Taproot signing and verification, BIP 341 and BIP 342: `taprootSigHash` computes the digest a Taproot signature signs, for the key path and for a leaf of a script path; `taprootOutputSecKey` tweaks a secret key as `taprootOutputKey` tweaks its public key; `signTx` signs a `SigInput` of a Taproot output by its key path, with a key whose x-only public key is the output key or whose tweak without a script tree is, as a BIP 86 wallet spends, and `signTaprootInput` signs one input; `verifyStdTx` verifies key path spends, and script path spends whose leaf is a single key check. `TaprootSignature`, `encodeTaprootSig` and `decodeTaprootSig` are a Schnorr signature with its hash type, `isTaprootSigHash` tells the hash types a Taproot signature may use, and `sigHashDefault` is the default one. The key path vectors of BIP 341 and the BIP 86 vectors check them.
- The Taproot fields of PSBTs, BIP 371, in `Haskoin.Transaction.Psbt`: `tapKeySig`, `tapScriptSigs`, `tapLeafScripts`, `inputTapDerivations`, `inputTapInternalKey`, `inputTapMerkleRoot`, `outputTapInternalKey`, `outputTapTree` and `outputTapDerivations`, with their inserts. They are checked against the spec when a PSBT is read. `signPsbt` signs a Taproot coin by its key path when the input has its internal key, and by each leaf script that is a single key check; `finalizePsbt` finalizes both. The test vectors of BIP 371 check them.
- `tapTreeLeaves` and `tapTreeFromLeaves` in `Haskoin.Transaction.Taproot` convert a script tree to and from its leaves with their depth, the form of `PSBT_OUT_TAP_TREE`. `encodeControlBlock` and `decodeControlBlock` build and read a control block, which must be 33 bytes plus 32 per node with at most `maxControlBlockNodes` (128) nodes. `leafHash`, `keyParity` and `tapscriptLeafVersion` are exported.
- `txWitnessHash` in `Haskoin.Transaction.Common` is the witness transaction id of BIP 141. `txWeight` and `txVirtualSize` give the weight and the virtual size of a transaction, and `hasWitness` tells whether it has a witness.
- `InputKind` and `OutputKind` in `Haskoin.Transaction.Builder` name the kinds of inputs and outputs: pay-to-public-key, pay-to-public-key-hash with a compressed or an uncompressed key, pay-to-script-hash multisig, the native and nested SegWit kinds, Taproot, pay-to-script-hash of a 256-bit hash, and any other output script by its size. `guessTxWeight`, `guessTxSize` and `guessTxFee` estimate the weight, the virtual size and the fee of a transaction of those kinds, with `inputWeight` and `outputSize` per kind. The guess is an upper bound: it counts 72 bytes per signature, the one-byte empty witness stack of a legacy input in a transaction with a witness, and two bytes for each count of a multisig script above 16.
- `Signer` in `Haskoin.Transaction.Psbt` is a record: `keyOfRecord` gives the key a derivation record names, as before, and `keyOfHash` the key of a public key hash, so that `signPsbt` signs the coins whose keys it holds when the input has no derivation record. `keySigner` provides both, `xPrvSigner` the first.
- Tests for every function of the `Haskoin.Transaction` and `Haskoin.Util` modules, with the key path vectors of BIP 341, the vectors of BIP 86 and BIP 371, and literal sizes, ids and fee estimates.
- `connectBlock` and `connectBlocks` now check that a header carries the difficulty bits the chain requires, as `ContextualCheckBlockHeader` does in Bitcoin Core. `validBlock` takes the required bits as a new argument. Without this check a chain of headers mined at the minimum difficulty was accepted.
- `asertAnchor` finds the anchor block of the aserti3-2d algorithm for the chain that ends at a given block. `mtp` is now the median time past of the block itself, as in Bitcoin Core, instead of its parent's.
- `getVarIntList` and `putVarIntList` in `Haskoin.Network.Common` read and write lists with their `VarInt` count. A count above `maxListSize` (32 MiB, the `MAX_SIZE` of Bitcoin Core) fails the parse instead of wrapping around and reading an empty list. Blocks, Merkle blocks, `getblocks`, `getheaders`, `headers`, `inv`, `getdata`, `notfound` and `addr` messages use them.
- `genesisTx` in `Network` holds the coinbase transaction of the genesis block. `Haskoin.Transaction.Genesis` exports `mainnetGenesisTx`, `testnet4GenesisTx` and `genesisCoinbase`.
- `skipHeight` and `medianTime` are exported from `Haskoin.Block.Headers`.
- Tests for every function of the `Haskoin.Block` modules, with vectors from Bitcoin Core and from mainnet block 100000.

- PSBT version 2 (BIP 370) in `Haskoin.Transaction.Psbt`: a PSBT of version 2 is read and written as its maps, with the unsigned transaction its fields describe and the lock time they determine. The roles take both versions, and version 2 has its constructor (`addInput`, `addOutput`), its updater (`setInputSequence`), the flags of `PSBT_GLOBAL_TX_MODIFIABLE`, which the signer and the combiner keep as the spec and Bitcoin Core do, and conversion between the versions (`withVersion`). The test vectors of BIP 370 and files of Bitcoin Core 32.1 check it.
- `addrToBase58`, `addrToBech32` and `addrToCash` encode an address in one chosen format. `addrToBase58` gives the legacy form of a Bitcoin Cash address.
- Token-aware CashAddr addresses (types 2 and 3) can be paid. `addressToOutput`, `addressHash160` and `addressHash256` treat them like their plain P2PKH, P2SH and P2SH32 counterparts.
- `decodeSecKey` in `Haskoin.Crypto.Keys.Common` builds a secret key from 32 bytes and refuses zero and values at or above the curve order. `fromWif`, `fromMiniKey`, `xPrvImport`, `makeXPrvKey` and the binary form of `PrivateKey` use it. The `secKey` of secp256k1-haskell 1.7.0 only checks the length, so such keys used to import and then crash `derivePubKey` and `signMsg` with an error call.
- Derivation paths accept `h` and `H` as hardened markers, so `m/84h/0h/0h` parses. Bitcoin Core and BIP 380 write `'` or `h`, and BIP 32 writes a subscript H.
- Tests for BIP32 test vectors 4 and 5, for a BIP39 passphrase with accented letters, and for every function of the `Haskoin.Crypto` modules.
- The P2P messages added since 2016: `addrv2` and `sendaddrv2` (BIP 155) with `AddrV2`, `NetworkAddressV2` and conversions from and to `addr` entries; `feefilter` (BIP 133); `sendcmpct`, `cmpctblock`, `getblocktxn` and `blocktxn` (BIP 152) in `Haskoin.Network.CompactBlock`; `getcfilters`, `cfilter`, `getcfheaders`, `cfheaders`, `getcfcheckpt` and `cfcheckpt` (BIP 157) in `Haskoin.Network.BlockFilter`; `wtxidrelay` (BIP 339) and `sendtxrcncl` (BIP 330). The inventory types `InvCompactBlock` and `InvWTx`, and the service bits `nodeCompactFilters`, `nodeNetworkLimited` and `nodeP2PV2`.
- `maxMessageSize` in `Network` bounds the payload `getMessage` reads: 4,000,000 bytes on Bitcoin, as in Bitcoin Core, and twice the block size on Bitcoin Cash.
- `scriptPushData` lists the data elements a script pushes, as `GetOp` does in Bitcoin Core.
- `getVarIntBytes` and `putVarIntBytes` read and write bytes with their count, under the same limit as lists.
- Tests with fixed wire bytes for every message type, the sample `version`, `verack` and `addr` messages of the protocol documentation, and every function of the `Haskoin.Network` modules.
- `pushOpData` gives the data that a push opcode puts on the stack, and `isMinimalPush` tells whether a push is in its shortest encoding, the rule of `CheckMinimalPush` in Bitcoin Core.
- `OP_CHECKSIGADD` is a pattern synonym for opcode 0xba, which `OP_CHECKDATASIG` also names, so a Tapscript can be written with the name of BIP 342.
- `NestedWitnessInput` is the input script of a P2SH-P2WPKH or P2SH-P2WSH output: a push of the witness output script. `decodeInput`, `encodeInput`, `inputAddress` and the signer use it, and `isNestedWitnessInput` tests for it. Such an input used to fail to decode.
- `maxMultisigKeys` is 20, the `MAX_PUBKEYS_PER_MULTISIG` of Bitcoin Core. `decodeOutput` reads a multisig output with 17 to 20 keys, whose counts are one-byte pushes, and `encodeOutput` writes one. Only 16 keys used to be supported.
- `decodePubKey` in `Haskoin.Crypto.Keys.Common` reads a public key from bytes that must hold the key and nothing else.
- Tests for every function of the `Haskoin.Script` modules, with literal vectors from BIP 67, BIP 143, BIP 173 and BIP 341.

### Changed

- `makeSignature`, and with it `signTx`, `signInput` and `signPsbt`, refuse to sign a legacy input with `SIGHASH_SINGLE` when the input has no output at its index. The digest of that case is the constant 1, which commits to nothing, so the signature would spend any other coin of the key wherever the same case comes up. `txSigHash` still computes that digest, as a node must to verify such signatures, and `verifyStdInput` still accepts them. A SegWit input is signed in that case, since the BIP 143 digest commits to the coin.
- `Signer` has a new field, `acceptedSigHashes`: the sighash types it signs with. `keySigner` and `xPrvSigner` set it to `defaultSigHashes`, which are `SIGHASH_DEFAULT` and `SIGHASH_ALL`. `signPsbt` refuses an input that asks for another type, as BIP 174 asks of a signer: the other types leave part of the transaction unsigned, and the PSBT comes from someone else. A PSBT asking for `SIGHASH_NONE` or `SIGHASH_SINGLE` used to be signed as asked. The fork id flag is not compared, since the network decides it.
- `PrivateKey` and `XPrvKey` show their secret as `<redacted>`, and no longer have a `Read` instance; nor does `XKey`. The derived instances printed the key, and for `XPrvKey` the chain code, so a value in a log or an error message gave the coins away. `toWif` and `xPrvExport` write a key out.
- `prvSubKey`, `pubSubKey`, `hardSubKey` and `cycleIndex` throw `DerivationException` for a child index with the hard bit set, like every other failure of a derivation. They used to call `error`.
- A transaction with no inputs whose next byte, the flags of BIP 144, is neither 0x00 nor 0x01 fails to parse with "Unknown transaction optional data", as in Bitcoin Core. Such bytes used to parse as a legacy transaction with no inputs that did not serialize back to the same bytes. A `Tx` string literal must hold the transaction and nothing else, as `DecodeHexTx` requires in Bitcoin Core.
- The documentation of `decodeBase58` and `decodeBase58Check` says that their cost grows with the square of the length and that callers must bound untrusted input. The decoders of the library bound it already.
- `taprootOutputKey` and `taprootScriptOutput` tweak the x-only internal key, as BIP 341 defines the output key. An internal key with an odd y coordinate used to be tweaked as a full point, which gave an output key and an address no other wallet derives from that key, and that a BIP 341 signer could not spend.
- `viewTaprootWitness` reads a witness in the order of BIP 341: the annex last, then the control block, then the script, then the stack. It used to read the control block and the script in the other order, and so decoded no real script path witness. `encodeTaprootWitness` writes the annex only when there is one; it used to append an empty item, which made the witness invalid. The control block of a `ScriptPathData` is a list of digests, and a control block of a wrong length is refused. `KeyPathSpend` carries the annex of a key path spend.
- `signPsbt` applies the checks of the BIP 174 signer. A coin known from `PSBT_IN_WITNESS_UTXO` alone is signed only with a witness signature, since the legacy digest does not commit to the amount; the previous transaction is used first, and a witness output that is not its output is refused. A sighash type no node accepts, or whose fork id flag does not fit the network, is refused instead of signed. A redeem script that does not hash to the coin, or a witness script that does not hash to the witness program, is refused. An input whose coin script is not standard is left alone instead of failing the PSBT.
- `finalizePsbt` takes the `Network` and verifies every signature it uses, against the digest of the coin and the sighash type of the input when it has one, as `PSBTInputSignedAndVerified` does in Bitcoin Core. A signature that does not verify, is not a signature, or uses another sighash type is refused. It used to finalize any bytes stored as a signature.
- `mergeTxs` leaves an input that no transaction signed as it is. It used to crash with `Prelude.head: empty list`.
- `chooseCoins` takes the kinds of the outputs and a fee rate per virtual byte, and estimates the fee from the `coinInputKind` of each coin, a new method of `Coin`. `chooseMSCoins`, `chooseMSCoinsSink`, `guessMSTxFee` and `guessMSSize` are gone, since the kind of input lives on the coin. The old estimate counted every input as pay-to-public-key-hash and charged bytes rather than virtual bytes, so a SegWit wallet overpaid fees by about 60 %.
- `hexToTxHash`, and the `Read`, string and JSON forms of `TxHash` and `OutPoint`, refuse hex that is not exactly 32 bytes. Longer hex used to be accepted with its leading bytes dropped.
- Transaction parsing bounds the counts of inputs, outputs, witness stacks and witness items by `maxListSize`, as `ReadCompactSize` does in Bitcoin Core; a count of 2^64 - 1 used to wrap around and read as zero. A transaction with the witness marker but no witness item is refused ("Superfluous witness record"), as Bitcoin Core refuses it. A transaction whose witness stacks are all empty is serialized without the marker, and `hasWitness` is false for it.
- `verifyStdTx` and `verifyStdInput` take the coins of every input, matched by outpoint, so that Taproot inputs can be verified. A witness on an input whose coin is not a witness program is refused, as `VerifyScript` refuses it in Bitcoin Core, and `verifyStdTx` refuses outputs that spend more than the coins hold.
- `nosigTxHash` removes the witness as well as the input scripts, so that it is the same before and after signing a SegWit input.
- `getBits` raises an error for input shorter than the bits asked, `getList` and `getLengthBytes` refuse a count that does not fit an `Int`, and `unmarshalLazy` returns `Either String a` instead of throwing.
- `setInputSequence` refuses to change the sequence of an input that is signed, since every signature commits to it.
- `WitnessProgram`, `WitnessProgramPKH`, `MAST`, `TaprootWitness` and `ScriptPathData` have `Show` and `Eq` instances.
- The package requires secp256k1-haskell 2.0.0, whose `normalizeSig` is total. `verifyHashSig` normalises the signature with it, and `isCanonicalHalfOrder` is its `isLowS`.
- `buildMerkleRoot` returns `Either String MerkleRoot`. It fails for an empty list, which used to crash, and for a mutated tree in which two sibling nodes are identical (CVE-2012-2459). `extractMatches` rejects such a tree too, as `CPartialMerkleTree::TraverseAndExtract` does in Bitcoin Core, and reports why a partial tree is malformed.
- `buildMerkleRoot`, `buildPartialMerkle` and `calcHash` build the tree in linear time instead of quadratic. `decodeMerkleFlags` is linear too; it took a minute for 100 KB of flags, which a peer could send in a `merkleblock` message.
- `genesisBlock` no longer takes a `Ctx` and returns the right coinbase for every network. Bitcoin testnet4 has its own genesis coinbase, so `genesisBlock btcTest4` used to return a block whose transactions did not match its header.
- The `merkleroot` field of the JSON form of `BlockHeader` is in display order, like `prevblock` and the `getblockheader` RPC call of Bitcoin Core. It was in internal byte order.
- `hexToBlockHash` and the JSON parser of `BlockHeader` reject a hash that is not exactly 32 bytes. They used to accept longer input and drop the leading bytes.
- `computeAsertBits` takes the proof-of-work limit of the network as its first argument instead of using the mainnet limit.
- `connectBlocks` adds each header to the store as it passes, so a batch with a bad header keeps the headers before it and makes the last of them the best block when it has the most work.
- `Ord BlockNode` compares the height and then the header, so that it agrees with `Eq`, which compares the header.
- `appendBlocks` dates every block one target spacing after its parent, so the chains it mines pass the median time past rule.
- `blockLocatorNodes` steps back like `LocatorEntries` in Bitcoin Core and lists the genesis block once.
- `encodeCompact` raises an error for a number wider than 255 bytes instead of wrapping the exponent.
- `traverseAndBuild` and `traverseAndExtract` are no longer exported.
- `getMessage` consumes exactly one message. It used to leave the payload in the stream and let the payload parser read past the declared length, so bytes outside the checksum could end up in a message. It now checks the magic before reading the payload, refuses a payload above `maxMessageSize`, and accepts a payload on message types that carry none, as Bitcoin Core does.
- `VarInt` refuses an encoding longer than the value needs, as `ReadCompactSize` does in Bitcoin Core. A transaction with such an encoding used to parse and re-serialize to different bytes. `VarString` refuses a count above `maxListSize`.
- `MessageCommand` refuses a name with a byte outside printable ASCII or with a byte other than NUL after it, as Bitcoin Core does, and serializing a name longer than twelve bytes is an error instead of a silent truncation.
- The `extra` field of `Reject` is a `Maybe Hash256`. It was a `ByteString` that only round-tripped when empty or 32 bytes long.
- `Version` refuses a user agent longer than 256 bytes, as Bitcoin Core does.
- `BloomFilter` refuses a filter above 36000 bytes or 50 hash functions when parsing, as Bitcoin Core refuses such a `filterload`, and reads its bytes in one go instead of one at a time. `FilterAdd` refuses an element above 520 bytes. `BloomFlags` reads only the two low bits of its byte, as Bitcoin Core does.
- `bloomRelevantUpdate` matches the data pushed by every output script, standard or not, and inserts outpoints according to the flags, as `IsRelevantAndUpdate` does in Bitcoin Core. It used to raise an error for any transaction with a non-standard output, and for a matching output that was not pay-to-pubkey or pay-to-multisig under `BloomUpdateP2PubKeyOnly`. It returns `Just` the filter whenever an output matches, unchanged under `BloomUpdateNone`.
- `bloomInsert` and `bloomContains` treat a filter with zero hash functions as matching everything, as Bitcoin Core does. `bloomInsert` used to loop over 2^32 hash functions and `bloomContains` used to answer `False`. `bloomCreate` gives zero hash functions for zero elements.
- `bip34Block` in `Network` is split into `bip34Height` and `bip34Hash`, the hash being optional. `btcRegTest` activates BIP34, BIP65 and BIP66 at height 1, as Bitcoin Core regtest does; it had the heights of Bitcoin Cash Node regtest. `bchRegTest` has the 32 MB block size of Bitcoin Cash Node.
- `arbitraryBloomFilter` generates a `BloomFilter` with random bits instead of a tuple.
- Replace the PSBT module with `Haskoin.Transaction.Psbt`, which keeps every field of a PSBT, known or not, writes maps with their keys in order as Bitcoin Core does, refuses what breaks BIP 174 (duplicate keys, keys out of shape, bytes after the last map, other versions), and reads and writes the global xpub and proprietary fields. It still creates, combines, signs, finalizes and extracts. The `Haskoin.Transaction.Partial` module and its types are gone.
- `pubKeyWitnessAddr` and `pubKeyCompatWitnessAddr` now return `Maybe Address` and refuse uncompressed keys. BIP 143 makes witness spends with uncompressed keys non-standard, so coins sent to such an address could not be spent through the normal network.
- The `WitnessAddress` and `CashAddress` constructors are now patterns that can only match. Build these addresses with `witnessAddress` and `cashAddress`, which validate the version and payload and return the dedicated constructor when one exists. Every address now has a single representation, so equal addresses compare equal.
- `outputAddress` and `scriptToAddress` no longer report the P2PKH address of the key for a pay-to-public-key output. Such coins cannot be spent with the P2PKH input script, so the address was misleading.
- `convertBits` in `Haskoin.Util.Helpers` returns `Maybe [Word]` and fails on padding bits that are not zero, or that are wide enough to hold a whole input digit, when padding is not allowed.
- JSON encoding of an address that has no text form on the given network now fails with an error instead of writing `null`.
- `mnemonicToSeed` NFKD-normalises the sentence and the passphrase, as BIP39 requires and as Trezor, Electrum, python-mnemonic and bitcoinjs do. A passphrase with accented letters used to give a seed that no other wallet derives, so the funds could not be restored elsewhere. `fromMnemonic` normalises the sentence before looking up its words. This adds a dependency on `unicode-transforms`.
- `toMnemonic` accepts 16 to 32 bytes of entropy and `fromMnemonic` accepts sentences of 12, 15, 18, 21 or 24 words, the sizes BIP39 allows. Entropy of 4 to 12 bytes and of 36 to 64 bytes, and sentences of 3 to 9 and 27 to 48 words, were accepted before, and no other wallet reads them. A word that is not in the list is reported with the `fromMnemonic:` prefix.
- `xPrvImport` and `xPubImport` require a payload of exactly 78 bytes, as Bitcoin Core does. Trailing bytes and an uncompressed public key used to be accepted. They also refuse a key at depth 0 whose parent fingerprint or index is not zero, as BIP32 test vector 5 requires.
- `fromWif` refuses strings longer than 52 characters, and `xPrvImport` and `xPubImport` strings longer than 112, before decoding them. No valid key is longer, and the time to decode Base58 grows with the square of the length.
- `prvSubKey`, `pubSubKey` and `hardSubKey` throw `DerivationException` when the parent is at depth 255. The depth of the child used to wrap around to 0.
- Parsing a derivation path reads each index as an unbounded integer and accepts decimal digits only. `m/4294967296` used to wrap around to `m/0`, and hex, parenthesised and signed numbers were accepted.
- The JSON form of `Sig` is decoded with `decodeStrictSig`, like the binary form, so a high-S signature is refused by both.
- The `Read` instances of `Hash160`, `Hash256` and `Hash512`, and `textToFingerprint`, refuse hex of the wrong length, as the string literal instances already did. A two-byte hash could be read and then crash `signHash`.
- `encodeOutput` returns `Either String Script`. It fails for a `PayMulSig` whose required count is not between 1 and its number of keys or that has more than 20 keys, and for a `PayWitness` whose version is 0 or above 16 or whose program is not 2 to 40 bytes long. Those values used to crash with an `error` call. `marshalPut` still fails with an `error` call for them, since it cannot report a failure.
- `txSigHash` and `txSigHashForkId` return `Either String Hash256`. They fail for an input index the transaction does not have. With `SIGHASH_ALL`, `txSigHash` used to return a digest over the transaction without any script code for such an index, and crash for the other hash types. `makeSignature` and `makeSigHash` return `Either` too.
- On a network with a fork id, `txSigHash` requires the `SIGHASH_FORKID` flag and `decodeTxSig` rejects a signature without it. `makeSignature` sets the flag, so `signTx bch` with a plain `sigHashAll` produces a signature the network accepts. It used to sign the legacy digest, which Bitcoin Cash has rejected since 2017.
- `isSigHashUnknown` is the test of `IsDefinedHashtypeSignature` in Bitcoin Core: after masking the `SIGHASH_ANYONECANPAY` and `SIGHASH_FORKID` bits, the hash type byte must be 1, 2 or 3. A byte such as 0x21 used to pass and be signed, although every node rejects it under `STRICTENC`.
- `opPushData` gives the minimal encoding of BIP 62: `OP_0` for the empty string, `OP_1` to `OP_16` for one byte from 1 to 16 and `OP_1NEGATE` for the byte 0x81. The empty push used to be an `OP_PUSHDATA` that serialized to the byte of `OP_0` but was not equal to it.
- `DataCarrier` holds the data of every push after `OP_RETURN`, as a list, since `TxoutType::NULL_DATA` of Bitcoin Core is `OP_RETURN` followed by any pushes. A bare `OP_RETURN`, several pushes and an empty push used to be "Non-standard output".
- `intToScriptOp` returns `Either String ScriptOp` instead of crashing outside 1 to 16. `scriptOpToInt` no longer serializes its argument, so it cannot crash on an `OP_PUSHDATA` whose payload does not fit its type.
- `sortMulSig` returns any output that is not a multisig unchanged instead of crashing.
- `decodeInput` reads the input of a pay-to-script-hash output as its redeem script requires. A multisig template with the redeem script and no signature yet, `OP_0 <redeem>`, is a `SpendMulSig []`, which `mergeTxs` used to reject. An input that does not fit its redeem script fails.
- The generators of `Haskoin.Util.Arbitrary.Script` produce pushes of every `PushDataType`, pushes that are not minimal, multisig outputs of up to 20 keys, data carriers with any number of pushes, nested witness inputs, and, on networks with a fork id, only hash types with the flag.

### Fixed

- A block whose timestamp equals the median time past of its parent is rejected, as in Bitcoin Core. It used to be accepted.
- `connectBlocks` keeps the block that was seen first as the best block when a competing block has the same work and height, as `connectBlock` and Bitcoin Core do. It used to switch the best block to every competitor.
- `calcNextWork` and `computeTarget` measure the time span of a retarget period as a signed number. A period whose last block is dated before its first block used to wrap around to four times the target timespan instead of being limited to a quarter.
- `headerWork` returns zero for bits that are negative, overflow or encode a zero target, like `GetBlockProof` in Bitcoin Core. It used to divide by zero for bits `0x03800001`.
- The block version is compared as a signed number, as in Bitcoin Core, so versions with the top bit set are rejected once BIP34 is active.
- The Bitcoin Cash difficulty algorithms follow Bitcoin Cash Node: the minimum-difficulty rule of test networks applies to the ASERT algorithm and no longer applies to the EDA and DAA algorithms on mainnet, the EDA returns the bits of the last block without minimum difficulty on test networks, `getSuitableBlock` picks the same block as Bitcoin Cash Node when timestamps are equal, `computeTarget` no longer overshoots by one, the ASERT anchor is the first block whose own median time past reaches the activation time, and regtest never retargets.
- A PSBT of another version is refused by its version. The unsigned transaction was looked for first, and a PSBT of version 2 holds none.
- `addressBytes` returned a length-prefixed value for a generic CashAddr instead of the raw hash.
- Base58, Bech32 and CashAddr decoders accepted non-ASCII look-alike characters. Base58 truncated code points to one byte and Bech32 used Unicode case folding. All three now accept ASCII only, as the specifications require.
- `cashAddrDecode` accepted mixed-case strings, which the CashAddr specification rejects.
- CashAddr decoding accepted non-canonical strings whose padding bits were not zero, or that carried an extra group of padding, so several strings could stand for the same address.
- `textToAddr` decoded Base58 input of any length, with a cost growing with the square of the length. Strings longer than any valid address are now rejected first.
- Binary deserialization of an address now validates the witness version, the CashAddr type and the payload length, and checks the length prefix before converting it to an `Int`. Previously an invalid value could be read and later crash `addressToScript`.
- The Bech32 and bit conversion accumulators are masked so that they cannot overflow on long inputs.
- `encodeOutput` had no case for `PayScript32Hash` and crashed on it, so a P2SH32 address could not be turned into a script.
- The P2WSH test generator produced P2WPKH addresses.
- `fromWif` threw an exception on a Base58Check string with an empty payload, such as `3QJmnh`, also through the JSON parser of `PrivateKey`. It returns `Nothing` now.
- The JSON parser of `PublicKey` accepted bytes after the key.
- `decodeOutput` matches the output templates on their exact bytes, as Bitcoin Core does. A script that wrote the hash of a P2PKH, P2SH, P2SH32 or witness output with `OP_PUSHDATA1` or a longer push used to decode as that output and give its address. By consensus such a script is not a P2SH or witness output at all, and anyone can spend it, so a wallet could credit a payment to its address that was not one.
- A public key pushed in a script or a witness must fill its push. A 65-byte item that starts with 0x02 or 0x03 used to parse as the 33-byte key it starts with, so `decodeOutput`, `decodeInput` and the witness decoders reported a key the script did not hold, and `verifyStdTx` accepted a P2PKH or P2WPKH spend whose key item carried 32 extra bytes, which no node accepts.
- `verifyStdInput` returns `False` for an input index the transaction does not have, and `parseExistingSigs` reads no witness signatures when the witness list is shorter than the input index. Both used to crash.

## [1.4.0] - 2026-10-31

### Added

- Bitcoin testnet4 network (`btctest4`) with the BIP94 block storm and time warp rules.

### Changed

- Update DNS seeds to match Bitcoin Core and Bitcoin Cash Node. Drop the Bitcoin ABC seeds, which now serve eCash.
- This package now requires base16 2.0 and secp256k1-haskell 0.7.

### Fixed

- Compute the difficulty retarget in `nextPowWorkRequired` and `nextEdaWorkRequired`, which never reached their retarget branches.
- Fix the Bitcoin Cash DAA activation height, which had a typo (404031 instead of 504032).
- Start the DAA one block later on Bitcoin Cash testnet and testnet4, to match Bitcoin Cash Node.
- Fix the Bitcoin Cash ASERT half-life, which must be two days.

## [1.3.0] - 2026-08-12

### Changed

- Make script and address parsing more strict.
- Use smart constructors for addresses to avoid inconsistent or incorrect represtentations.

### Fixed

- Support Bitcoin Cash 256-bit pay-to-script-hash scripts and addresses.
- Make addresses of incorrect length invalid.
- Avoid decoding scripts as standard when hash or public key length incorrect.
- Fix secp256 library function names.

## [1.2.2] - 2025-05-08

### Changed

- Standardize author name and correct README link.

## [1.2.1] - 2025-05-08

### Changed

- New home in github.com/jprupp rather than github.com/haskoin.

## [1.2.0] - 2023-07-23

### Changed

- Move from `cryptonite` to `crypton` for now.

## [1.1.0] - 2023-03-14

### Changed

- Update upstream dependencies & LTS Haskell.

## [1.0.4] - 2023-10-09

### Changed

- Export the BIP39 word list
- Add new BIP39 test vectors

## [1.0.3] - 2023-09-02

### Changed

- New dependency on data-default
- Renamed some arbitrary (test) functions for clarity
- Reworked the identity testing tool to include Marshal and MarshalJSON classes

## [1.0.2] - 2023-08-04

### Fixed

- Text files needed for testing now in tarball.

## [1.0.1] - 2023-08-03

### Changed

- Do not use alternative monad for Either String values.

## [1.0.0] - 2023-07-28

### Changed

- Shorten all field names allow duplicates, using DuplicateRecordFields extension.
- Use OverloadedRecordDot language extension and syntax.
- Use explicit context object from secp256k1-haskell library.
- Unify serialization into custom Marhsal and MarshalJSON classes.
- Use ormolu for formatting.
- Simplify module organisation.
- Strongly break backwards compatibility.

## [0.22.0] - 2023-06-28

### Changed

- Upgrade to lastest secp256k1 and base16 packages.

## [0.21.2] - 2022-04-13

### Changed

- Serialisation test now works for both strict and lazy bytestrings.

## [0.21.1] - 2021-12-13

### Changed

- Make Base58 faster.

## [0.21.0] - 2022-11-23

### Added

- BCH Testnet4 support.

### Changed

- Fix inconsistent serialization/deserialization issues.

### Fixed

- Makes `finalScriptWitness` field encoding conform to bitcoin core.
- Fixes bug in `finalizeTransaction`

### Added

- Signing support for PSBTs
- Helper function for merging PSBTs
- More PSBT tests
- Partial support for taproot

## [0.20.5] - 2021-09-13

### Added

- Support Bech32m address format for Taproot.

## [0.20.4] - 2021-06-08

### Fixed

- Add missing case for witness version.

## [0.20.3] - 2021-05-17

### Fixed

- Allow unknown inv types.

## [0.20.2] - 2021-05-17

### Fixed

- Allow unknown messages of zero length.

## [0.20.1] - 2021-05-14

### Fixed

- Correct case where binary search returned the wrong element.

## [0.20.0] - 2021-02-22

### Chaged

- Use bytes instead of binary or cereal.

## [0.19.0] - 2021-01-25

### Added

- Hashable instances for extended keys.

### Changed

- Mnemonic passphrases now `Text` instead of `ByteString`.

### Fixed

- Tests now pass for witness addresses.

## [0.18.0] - 2020-12-10

### Added

- Support SegWit addresses with version other than 0.

## [0.17.6] - 2020-12-07

### Added

- Serialize instances for `XPubKey` and `XPrvKey`.

## [0.17.5] - 2020-12-03

### Fixed

- Handle special case in block header binary search function.

## [0.17.4] - 2020-12-03

### Fixed

- Bounds check too restrictive in block header binary search function.

## [0.17.3] - 2020-11-17

### Changed

- Reduce minimum version of text package dependency.

## [0.17.2] - 2020-11-17

### Changed

- Update lists of seeds for all networks.

## [0.17.1] - 2020-11-02

### Changed

- Use the C-preprocessor to handle versions of `base16-bytestring`

## [0.17.0] - 2020-10-21

### Added

- Support for Bitcoin Cash November 2020 hard fork.
- Functions to find block headers matching arbitrary sorted attributes.

### Removed

- GenesisNode constructor for BlockNode type.

## [0.15.0] - 2020-07-23

### Added

- Add more test vectors

### Changed

- stringToAddr renamed to textToAddr
- Move ScriptOutput to Standard.hs
- Move WIF encoding/decoding to Keys.hs
- (breaking) rename `OP_NOP2` and `OP_NOP3` to `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` resp.
- Update to latest secp256k1 bindings.

## [0.14.1] - 2020-06-14

### Fixed

- Correct some Bitcoin Cash Testnet3 seeds.
- Add helpers for writing Data.Serialize and Data.Aeson identity tests

## [0.14.0] - 2020-06-14

### Changed

- Expose all modules for tests.
- Tests depend on library instead of having access to its source code.
- Use MIT license.
- Update seeds.
- Bump secp256k1-haskell dependency.

## [0.13.6] - 2020-06-05

### Changed

- Expose the Arbitrary test instances under Haskoin.Util.Arbitrary

## [0.13.5] - 2020-05-16

### Changed

- Provide meaningful JSON instances for most types.

## [0.13.4] - 2020-05-14

### Added

- Support for Bitcoin Cash May 2020 hard fork.

## [0.13.3] - 2020-05-08

### Changed

- Improve code and documentation organisation.

## [0.13.2] - 2020-05-08

### Changed

- Move all packages from Network.Haskoin namespace to Haskoin namespace.
- Expose all top-level modules directly.

## [0.13.1] - 2020-05-06

### Changed

- Faster JSON serialization.

## [0.13.0] - 2020-05-06

### Changed

- Consolidate all modules in Haskoin module.

### Removed

- Deprecate Network.Haskoin namespace.
- Hide QuickCheck generators in test suite.

## [0.12.0] - 2020-04-10

### Added

- Support for signing segwit transactions.
- High-level representation of segwit v0 data and auxilliary functions.

### Changed

- Adds handling of segwit signing parameters to transaction signing code.

## [0.10.1] - 2020-02-08

### Added

- Lower bound versions for some dependencies.

## [0.10.0] - 2020-01-15

### Added

- DeepSeq instances for all data types.

### Changed

- There is no `SockAddr` inside `NetworkAddress` anymore.

## [0.9.8] - 2020-01-01

### Added

- Ord instance for `DerivPathI`

## [0.9.7] - 2019-12-04

### Added

- JSON encoding/decoding for blocks.

### Fixed

- Fix lowercase HRP test for Bech32.

## [0.9.6] - 2019-10-29

### Added

- `bloomRelevantUpdate` implementation for Bloom filters (thanks to @IlyasRidhuan).

### Fixed

- Fix for Bech32 encoding (thanks to @pavel-main).

## [0.9.5] - 2019-10-23

### Added

- Expose functions added in 0.9.4.

## [0.9.4] - 2019-10-23

### Added

- Support for (P2SH-)P2WPKH addresses derived from extended keys.

### Changed

- Change names of backwards-compatible P2SH-P2WPKH functions from 0.9.3.

## [0.9.3] - 2019-10-22

### Added

- Some support for P2WPKH-over-P2SH addresses.

## [0.9.2] - 2019-10-09

### Removed

- Disable unnecessary `-O2` optimisation added in previous version.

### Added

- Allow decoding unknown P2P messages.

## [0.9.1] - 2019-10-02

### Added

- Add a function to produce a structured signature over a transaction.
- Enable `-O2` optimisations.

## [0.9.0] - 2019-04-12

### Changed

- Address conversion to string now defined for all inputs.

## [0.8.4] - 2018-12-05

### Added

- Add reward computation to block functions.
- Add PSBT BIP-174 types and functions.

## [0.8.3] - 2018-12-04

### Added

- Add reward halving interval parameter to network constants.

## [0.8.2] - 2018-11-06

### Added

- Recognize `OP_CHECKDATASIG` and `OP_CHECKDATASIGVERIFY` opcodes.

## [0.8.1] - 2018-10-13

### Added

- Add instances of `Hashable` and `Generic` where possible.

## [0.8.0] - 2018-10-13

### Removed

- Remove `deepseq` dependency.
- Remove network constant reference from address and extended keys.

## [0.7.0] - 2018-10-13

### Added

- Add `Serialize` instance for network constants.
- Add `Serialize` instance for addresses that includes network constants.

### Changed

- Move functions related to addresses from `Script` to `Address` module.

## [0.6.1] - 2018-10-09

### Added

- Compatibility with latest GHC and base.

### Changed

- Update minimum base to 4.9.

## [0.6.0] - 2018-10-08

### Changed

- Force initialization of addresses through smart constructor.
- Assume addresses are always valid when instantiated in code.
- Allow to provide unwrapped private keys to transaction signing functions.

## [0.5.2] - 2018-09-10

### Changed

- Make dependencies more specific.

## [0.5.1] - 2018-09-10

### Changed

- Remove some unneeded dependencies from `stack.yaml`.
- Change `secp256k1` dependency to `secp256k1-haskell`.

## [0.5.0] - 2018-09-09

### Added

- Support for Bitcoin Cash network block sychronization.
- Support for Bitcoin Cash signatures.
- Initial work on SegWit support.
- New version of `secp256k1` bindings.
- Block header validation.
- Support for RegTest networks on Bitcoin and Bitcoin Cash.
- Support for Bitcoin Cash Testnet3 Network.
- Support for new Haskoin Wallet.
- Minikey decoding for Casascius coins.
- New tests for various networks and new features.
- Added `CHANGELOG.md` file.
- Support for SegWit addresses.
- Support for CashAddr addresses.

### Changed

- Use of hpack `package.yaml` file to auto-generate Cabal file.
- Removal of dependency version limits, relying on `stack.yaml` instead.
- Tests moved to `hspec`.
- New documentation.
- Updated `.gitignore`.
- Renamed network constants to use same style for BTC and BCH.
- Network constants must be passed explicitly.
- Target LTS Haskell 12.9.

### Removed

- Removed `.stylish-haskell.yaml` files.
- Removed old `haskoin-node` and `haskoin-wallet` packages from main repository.
- Removed support for non-strict signatures and related tests.
- Removed script evaluator and related tests.
