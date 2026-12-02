# Validation of transactions and blocks

This folder explains how haskoin-core decides whether a transaction or a
block is valid, and why it is built the way it is. It is written for a reader
who knows Bitcoin but has not read this code. Its pages:

- this one: what validation does, how to call it, how it is laid out, which
  invariants hold and what enforces them, and how it is tested;
- [audit-bitcoin-core.md](audit-bitcoin-core.md): the audit of the rules of
  Bitcoin beside Bitcoin Core 32.1, what it compared and what it found;
- [mempool-bitcoin-core.md](mempool-bitcoin-core.md): the mempool of
  Bitcoin Core: the pool, which keeps transactions in the order they would
  be mined, the rules of acceptance, and how a program drives them.
- [fuzzing.md](fuzzing.md): the differential fuzzer against the nodes.

## What it does

A full node accepts a transaction only after it has run the script of every
coin the transaction spends, and a block only after it has done so for every
transaction in it. haskoin-core does the same, as a library of pure
functions: you hand it a transaction or a block, the coins it spends and a
few facts about the chain, and it answers `Right` or the reason for the
refusal. It reads no disk and no network, and keeps no state between calls:
what one block leaves for the next is a value that the caller keeps.

It follows two reference nodes, and nothing else:

| Chain        | Reference node    | Version |
|--------------|-------------------|---------|
| Bitcoin      | Bitcoin Core      | 32.1    |
| Bitcoin Cash | Bitcoin Cash Node | 29.2.0  |

Each rule is a port of the function of the node that enforces it, and its
comment names that function. Where a BIP or a specification and the node
disagree, the node wins: the node is what the network runs. The `chain`
field of a `Network` says which node a network follows.

### Two sets of rules: blocks and relay

A node refuses to relay some transactions that it accepts in a block (its
"policy", or "standardness"). The library has both:

- **Block rules** ("consensus"): what makes a block invalid for every node.
- **Relay rules**: what a node with default settings refuses to take into
  its mempool. A transaction to publish must pass these. They do not include
  the rules that need a mempool: the fee rate against the pool, conflicts,
  replacement, packages, and limits on chains of unconfirmed transactions.
  Those are left to the caller.

The script interpreters still have the switches of the nodes (their "script
flags"), one by one, although most are always on today. The test vectors of
the nodes need them: they test one rule at a time by turning the others off.
Only two sets of switches are meant for use: the one a node applies to a
block, and the stricter one it applies to a transaction it relays.

## Only the rules of today: the anchor

A node carries every rule the chain ever had, with the height where each
began. This library carries only the rules that a transaction or a block
meets today:

- Bitcoin: everything up to and including Taproot (BIP 341 and 342).
- Bitcoin Cash: everything up to and including the upgrade of May 2026.

Blocks older than those rules are not validated in full. Each network has an
**anchor**: the first block that was mined under the rules of today. A block
below the anchor is taken on two proofs only: its header has the work that
the difficulty rules ask for, and the chain it belongs to reaches the
anchor, whose hash is a constant of the library. Its Merkle root is checked,
so that its transactions are those of its header, and its transactions are
applied to the set of unspent coins without running a script. The anchor
and every block above it are validated in full.

It skips scripts as a node does below its `assumevalid` block, but it is
stricter in one way. Bitcoin Core's `assumevalid` never refuses a chain: on a
chain without that block it checks every script. Bitcoin Core 32.1 also has
no checkpoints. This library cannot check the old blocks in full, so it
holds the anchor as a checkpoint (`connectBlocks`) and refuses a chain
without it. On Bitcoin that is a deliberate departure from the node; on
Bitcoin Cash the anchors are checkpoints of Bitcoin Cash Node already. What it saves is the port, and the
upkeep, of twelve years of rules that nothing new can meet. What it costs:
the library cannot tell a valid old block from an invalid one with valid
work that leads to the anchor. No such chain exists, since the anchor is
buried under years of work.

The difficulty rules are all kept, from the first block: without them the
work of a chain cannot be checked.

### The anchors

The anchor of a network is the field `anchor` of its `Network`, a height
and a hash, so that a network made by hand has its own. Where the rules of
today apply from block 1 (testnet4 and the regtest of Bitcoin), and on the
regtest of Bitcoin Cash, the anchor is the genesis block, height 0: no
block is below it, and every block but the genesis block, which no node
validates, is validated in full. On the regtest of Bitcoin Cash, a few rules
start later than block 1, as in the node, and the field `lateRules` of the
network says where: see [The regtest of Bitcoin Cash](#the-regtest-of-bitcoin-cash-rules-that-start-late).

| Network          | Height    | Hash of the anchor                                                 |
|------------------|-----------|--------------------------------------------------------------------|
| Bitcoin          | 709,632   | `0000000000000000000687bca986194dc2c1f949318629b44bb54ec0a94d8244` |
| Bitcoin testnet3 | 2,011,968 | `000000000000eb906ab072652b86b05a1afeb95df53ed5c5a63aa3574e1f1b33` |
| Bitcoin testnet4 | 0         | `00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043` |
| Bitcoin regtest  | 0         | `0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206` |
| Bitcoin Cash     | 951,145   | `000000000000000000f64dbed68370486f945097ba90b17e30d7bf5c43df7a60` |
| BCH testnet3     | 1,710,483 | `00000000078fe0c74ffa0c5221081c34774aa7d17a3c14c36f952f829463f120` |
| BCH testnet4     | 305,848   | `00000000601bf68f9927154cf55557b1c08245b4d415658d1cbcd1eb4502dabc` |
| BCH regtest      | 0         | `0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206` |

The hashes of Bitcoin and its testnet3 are those that mempool.space and
blockstream.info show, which agree. Those of the three public networks of
Bitcoin Cash are checkpoints of Bitcoin Cash Node 29.2.0. The others are
genesis blocks.

The heights come from the nodes. On Bitcoin, the anchor is the first block
where Taproot was enforced: 709,632 on the main network (the release notes
of Bitcoin Core 0.21.1), and on testnet3 2,011,968, which is
`MinBIP9WarningHeight` of Bitcoin Core 32.1 (2,013,984, "taproot activation
height + miner confirmation window") less the window of 2,016 blocks. On
Bitcoin Cash, it is the first block under the upgrade of May 2026:
`upgrade12Height + 1` of `chainparams.cpp` of Bitcoin Cash Node 29.2.0,
since the upgrade applies to a block whose parent is at that height or
above (`IsUpgrade12Enabled`).

### The regtest of Bitcoin Cash: rules that start late

Only the rules of today are ported, from the anchor up, and no old rule is
carried with the height where it began. The regtest of Bitcoin Cash is the
one exception, because the node itself makes it one: Bitcoin Cash Node
29.2.0 keeps on its regtest the heights of `CRegTestParams` in
`chainparams.cpp`, far above its anchor (the genesis block), so a regtest
node takes at low heights blocks that the rules of today refuse. A test
that hands such a node blocks, or compares its verdicts with the
library's, needs the library to answer as the node does at every height.
The field `lateRules` of the `Network` holds those heights; it is
`Nothing` on every other network, whose old heights are below their
anchors and stay unported.

| Rule of the node on regtest                                       | From height | Below it                       |
|-------------------------------------------------------------------|-------------|--------------------------------|
| BIP 68 relative lock times in a block (`CSVHeight`)               | 576         | not checked                    |
| lock times against the median time past of the parent (BIP 113)   | 576         | against the time of the block  |
| `OP_CHECKSEQUENCEVERIFY` (BIP 112)                                 | 576         | a no-op                        |
| `OP_CHECKLOCKTIMEVERIFY` (BIP 65, `BIP65Height`)                   | 1,351       | a no-op                        |
| the script flag of strict DER signatures (`BIP66Height`)           | 1,251       | off, which changes no verdict  |
| the height in the coinbase (BIP 34, `BIP34Height`)                 | 100,000,000 | not asked                      |
| BIP 30: no output that is already an unspent coin                  | every block |                                |

The flag of strict DER changes nothing because the flags of strict
encoding and of low S, on from block 1, ask for the same encoding. BIP 30
is checked on every block because the node skips it only above its BIP 34
block when that block has the hash `BIP34Hash`, zero on regtest; without
the height in the coinbase two blocks can have the same coinbase, and the
second is refused (`bad-txns-BIP30`) while the first is unspent. The
version of the header (`bad-version`, below 3 from 1,251 and below 4 from
1,351) was already a rule of `Haskoin.Block.Headers`, from the fields
`bip65Height` and `bip66Height`. The mempool of the node applies every rule
at every height, and so does the library. The other upgrades are at height
0 there, and the adaptive block size limit starts at the genesis block.

Bitcoin Core 32.1 starts every rule at height 0 or 1 on its regtest (BIP
34, 65, 66 and CSV at 1, segwit at 0, Taproot always, BIP 94 off, BIP 30 on
every block as in the library), so its networks have no `lateRules`.
`BitcoinCashNode/RegtestHeightsSpec` checks each rule of the table against
a node just below, at and above its height; `BitcoinCore/CoreSpec` checks
that Bitcoin Core applies them from block 1.

### The header chain holds the anchor

`connectBlocks` of `Haskoin.Block.Headers` treats the anchor as a
checkpoint: it refuses a header at the height of the anchor with another
hash, and a fork below the anchor once the best chain has reached it. A
block below the anchor is taken without its rules only because its chain
reaches the anchor, so a chain that does not is refused as early as can be.

### Starting at the anchor

A caller does not have to replay a chain from its genesis block. One that
loads the set of coins from elsewhere can start at the anchor, and needs two
things for it:

- **The coins after the parent of the anchor**, the block at the height of
  the anchor less one (`anchorParentHeight`). A network pins a commitment to
  that set, so that a set loaded from elsewhere can be checked: see
  [The commitment to the coin set](#the-commitment-to-the-coin-set).
- **On Bitcoin Cash, the state of the adaptive block size limit** (ABLA)
  after that parent. The rules of a block carry this value from block to
  block, and it began below the anchor. `Haskoin.Validation.Anchor` holds it
  for the three public networks (`anchorState` gives it to the caller):

| Network      | After block | Block size | Control size | Elastic buffer |
|--------------|-------------|------------|--------------|----------------|
| Bitcoin Cash | 951,144     | 92,287     | 16,000,000   | 16,000,000     |
| BCH testnet3 | 1,710,482   | 482        | 16,000,000   | 16,000,000     |
| BCH testnet4 | 305,847     | 464        | 1,000,000    | 1,000,000      |

On the main network the state cannot be assumed: 80 blocks between the
activation (845,890) and the anchor were larger than 10,666,667 bytes and
took the state off its floors for a block or two.
`scripts/abla-anchor-state.py` reads the size of each of those 105,255
blocks from a public Haskoin Store and replays them; the last large block
before the anchor is 912,251, so the state after 951,144 is back on its
floors. The test replays the blocks that matter, with the functions of the
library, from `data/bchn_abla_anchor_sizes.txt`. A state on its floors
after a block of at most 10,666,667 bytes leads to a state on its floors
whatever the size of the next block, so only the blocks that left the
floors, those until the state was back, and the parent of the anchor need
their sizes; the header of `Haskoin.Validation.AnchorSpec` gives the
argument in full. On the two test networks the node fixes the algorithm,
so the state is on its floors after every block. The size of block
1,710,482 of testnet3 comes from one explorer only (tbch.loping.net); it
changes no limit there.

## Hybrid validation: no script deep in the chain

The owner of the library set a rule for programs that import a long chain
(Haskoin Store from the files of a node): **no validation of the scripts
of a block under more than 100 blocks of valid proof of work**. It is an
explicit part of the API, beside full validation, never the default:

- `hybridDepth` is the depth, 100.
- `validationLevel net height tip` says which checks a block at `height`
  gets, given the tip (a `BlockNode`) of the best valid header chain, a
  chain that holds the block: `CoinsOnly` below the anchor (as
  `processBlock` does today); `AllButScripts` at or above the anchor when
  more than 100 blocks are on top of the block, that is
  `tip.height - height > 100`, and the tip has at least the minimum chain
  work of the network (`minimumChainWork`); `AllRules` otherwise, and for
  a tip below the block. With the tip exactly 100 above, the block
  gets every rule; with 101, no script. Of the two readings of "buried by
  more than 100 blocks" this is the one that checks more.
- `processBlockHybrid net tip` takes the arguments of `processBlock` after
  the tip, and gives the same `ProcessedBlock`, whose `level` says which
  checks were made (`validated` is `True` only for `AllRules`).

What a buried block keeps: its header chain and proof of work (checked by
`connectBlocks` before the block), its Merkle root, every rule of the
block and of its transactions that runs no script (`checkBlock`,
`contextualCheckBlock` and the connect pass of each node: sizes, coinbase,
BIP 34, lock times, amounts and fees, BIP 30, the order of transactions
and the tokens on Bitcoin Cash, the signature operations that Bitcoin
counts from the scripts without running them), the coin flow (each input
spends a coin that exists and is unspent), and the check of a pinned
commitment to the coin set for a caller that carries its hash. What it
loses: the scripts, and on Bitcoin Cash the limits on signature checks of
a transaction and of a block, which the node counts while the scripts run
(no count is taken from the caller's cache of scripts either, so that the
verdict does not depend on it).

**What a node that follows the rule accepts that a fully validating node
would not:** a block, under more than 100 blocks of the best valid header
chain, whose scripts fail, such as a spend without a valid signature. To
make one, miners with most of the work must build 100 blocks on a block
that every fully validating node refuses, losing the rewards of all of
them to those nodes. A node that follows the rule sees such a chain as
valid until a valid chain with more work comes.

**How it compares with assumevalid.** Bitcoin Core (and Bitcoin Cash Node,
with the same option) skips the scripts of the blocks that are ancestors
of a block named in its source (`-assumevalid`), when that block is in
the best header chain, the best header has the minimum chain work of the
network, and it is two weeks of work past the block being connected; all
else is checked, as here. Assumevalid trusts the reviewers of the source
and stops at a fixed block; the hybrid rule names no block and follows the
chain however long, and trusts only the work on top of a block: 100
blocks, the maturity of a coinbase (about 17 hours on Bitcoin), against
two weeks there. It is weaker against a majority of the work, and needs no
release to move.

**The minimum chain work.** Like assumevalid, the rule asks that the tip
have the minimum chain work of the network before it skips a script. A
node that has not yet seen a chain with that work may be fed a chain by
its peers alone, and the difficulty of such a chain can be far below that
of the real one: on Bitcoin Cash, aserti3-2d halves the difficulty of a
branch for every two days that its blocks are late, so a branch from a
block of months ago reaches the minimum difficulty within a few blocks,
and 100 blocks on top of a block cost nothing. Below the minimum chain
work, every block above the anchor gets every rule. The block must also
be on the chain of the tip: a block of another branch is buried only by
the blocks of its own branch.

## How to use it

`Haskoin.Validation` is the one module a program needs. It asks the `chain`
of the network which node to follow, and has one function for each
question:

- **A transaction to publish or relay**: `validateTransaction`, with the
  coins it spends and where the chain stands for the next block
  (`transactionContext` reads that from the header chain). It answers what
  the mempool of the node would answer, with the default relay policy
  (`validateTransactionWith` takes another).
- **A block**: `processBlock`, with the state that the previous block gave
  (`genesisState` for block 1, `anchorState` for a caller that starts at
  the anchor), where the chain stands for the block (`blockContext`), and
  the coins it spends. The header must have gone through `connectBlocks`
  first: nothing here checks its work again. The result holds the coins to
  remove and to add (keep them to undo the block), the fees, whether the
  rules were checked (not below the anchor), and the state for the next
  block.
- **A block, faster**: `processBlockSkipping` does not run again the
  scripts of transactions the caller verified when they entered its
  mempool, as the script cache of a node does. `processBlockParallel` runs
  the script checks as sparks, on every core of a program built with
  `-threaded` and run with `+RTS -N`. `prepareBlock` and
  `finishPreparedBlock` let a caller run them its own way.
- **A reorganisation**: undo the blocks of the old branch from the tip down
  with the changes their results gave (`undoBlockState` gives the state
  back), then connect the new branch.
- **A snapshot of the coins**: `anchorStateFromSnapshot` checks the hash of
  a set loaded from elsewhere against the commitment the network pins at
  the parent of the anchor, and gives the state to validate the anchor
  from; with `withUtxoHash`, `processBlock` checks the set again at each
  later pinned height ([Pinned commitments](#pinned-commitments)).

The coins are the caller's business. `Haskoin.Validation.UtxoMap` keeps a
set of coins in a `Map`, which suits tests and small tools; a program that
follows a main network keeps its coins in a database, reads those of a
block into a function (`UtxoView`), and writes the changes back.

The relative lock times in seconds of BIP 68 count from the median time
past of older blocks, which depend on the coins spent: `lockTimeHeights`
names those heights from the view of the coins, `chainContextAt` reads them
from the header store, and the `ChainContext` that comes out is a plain
value. `blockContext` and `transactionContext` do both.

```haskell
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

import Haskoin
import Haskoin.Validation
import Haskoin.Validation.UtxoMap

-- | Connect a block whose header is already in the header store: read where
-- the chain stands from the store, validate, and update the coins.
connectOne ::
  Network -> HeaderMemory -> UtxoMap -> ChainState -> Block -> Either String (UtxoMap, ChainState)
connectOne net headers coins st block = do
  let view = utxoMapView coins
      context = do
        parent <- getBlockHeader block.header.prev
        maybe (return (Left "unknown parent")) (\p -> blockContext p view block) parent
  ctx <- evalHeaderMemory context headers
  done <- either (Left . show . invalidBlockReason) Right (processBlock net st ctx view block)
  return (applyChanges done.changes coins, done.state)

-- | Whether the mempool of a node would take a transaction, given the coins
-- it spends and where the chain stands for the next block.
check :: Network -> ChainContext -> UtxoView -> Tx -> String
check net ctx view tx =
  either (show . invalidTxReason) (\ok -> "fee " <> show ok.fee) (validateTransaction net ctx view tx)

main :: IO ()
main = do
  print (anchorHeight btc, isBelowAnchor bch 100000)
  -- => (709632,True)
  let ctx = ChainContext {height = 200, medianTimePast = 1700000000, medianTimeAt = const Nothing}
      coin = OutPoint "0000000000000000000000000000000000000000000000000000000000000001" 0
  putStrLn (check btc ctx (const Nothing) (Tx 2 [TxIn coin "" 0] [] [] 0))
  -- => "bad-txns-vout-empty"
```

The README of the package has a longer example, which mines a block on
regtest, connects it and validates a transaction that spends its coin.

`Haskoin` does not re-export these modules: their records share a field name
(`height`) with records that `Haskoin` exports, which would break a program
that builds a `BlockNode` by its fields without `DuplicateRecordFields`.
Import `Haskoin.Validation` on purpose, and the modules of one chain
qualified, as their names repeat from one chain to the other.

## Layout

```
Haskoin.Validation                          one entry for both chains
Haskoin.Validation.Common                   coins, changes to the coins, where the chain stands
Haskoin.Validation.Anchor                   the anchor of each network, the ABLA state there
Haskoin.Validation.UtxoMap                  a set of coins in memory, for tests and small tools
Haskoin.Validation.UtxoHash                 the running hash of the coin set
Haskoin.Validation.Amount                   amounts and MAX_MONEY, shared by both chains
Haskoin.Validation.Merkle                   the Merkle root of a block, as both nodes compute it
Haskoin.Validation.Snapshot                 snapshots of the coin set: read, write, verify
Haskoin.Validation.Snapshot.Compress        the compressed coins of the nodes' files
Haskoin.Validation.NodeFiles                the block and undo files of a node: read and write
Haskoin.Validation.NodeFiles.ChainMap       the main chain of the files, each block with its undo record
Haskoin.Validation.NodeFiles.BlockTable     the records of the block files in packed arrays
Haskoin.Validation.NodeFiles.HashIndex      the row of a hash, for a million hashes

Haskoin.Validation.BitcoinCore.Interpreter  the script interpreter of Bitcoin Core
Haskoin.Validation.BitcoinCore.Interpreter.*    its flags, errors, numbers, opcode reader,
                                                signatures, digests, evaluator and VerifyScript
Haskoin.Validation.BitcoinCore.Transaction  block rules of a transaction, and its script checks
Haskoin.Validation.BitcoinCore.Policy       relay rules of a transaction (testmempoolaccept)
Haskoin.Validation.BitcoinCore.Block        rules of a block
Haskoin.Validation.BitcoinCore.Assumeutxo   the snapshot hashes that Bitcoin Core trusts

Haskoin.Validation.BitcoinCashNode.Interpreter  the script interpreter of Bitcoin Cash Node
Haskoin.Validation.BitcoinCashNode.Interpreter.*    its flags, errors, numbers, opcodes, reader,
                                                    stacks, cost metrics, context, signatures
                                                    and evaluator
Haskoin.Validation.BitcoinCashNode.Transaction  block rules of a transaction, CashTokens
Haskoin.Validation.BitcoinCashNode.Policy       relay rules of a transaction
Haskoin.Validation.BitcoinCashNode.Block        rules of a block
Haskoin.Validation.BitcoinCashNode.Abla         the adaptive block size limit

Haskoin.Crypto.MuHash                       MuHash3072, the coin set hash of Bitcoin Core
Haskoin.Crypto.EcMultiset                   the EC multiset hash of Bitcoin Cash Node
```

The two chains do not share an interpreter. They began as one program, and
have since grown apart: Bitcoin added the witness and Taproot; Bitcoin Cash
added large numbers, a cost budget for each input, tokens, opcodes that read
the transaction, loops and functions. One interpreter with a switch at every
difference would match neither node line for line, and matching the node
line for line is how this code is reviewed. So each interpreter is a port of
one file (`interpreter.cpp`), and can be read side by side with it. The older
modules `Haskoin.Script` and `Haskoin.Transaction` (templates, signing,
`verifyStdTx`, `Haskoin.Transaction.Judge`) are not used by validation, and
validation does not replace them: they build and sign, and recognise the
standard forms without running a script.

## Design choices

- **Pure code.** Every function is pure. The caller fetches the coins and
  the facts about the chain; the library does not know where they are kept.
  This is what lets Haskoin Store, a wallet or a test call the same code.
- **No partial functions.** No `head`, no `error`, no incomplete pattern,
  and no warning in the build. A limit of the nodes (the 1000 items of a
  stack, the 520 bytes of an item, the 4 bytes of a number) is checked where
  the node checks it, and gives the error the node gives.
- **Invariants in types, and properties for the rest.** A fact that a type
  can carry is carried by one: the stacks of Bitcoin Cash count their items
  inside an abstract type, an amount converted to 64 bits comes from the one
  function that checks its range. What a type cannot say, such as that the
  opcode readers never read past the end of a script, is a QuickCheck
  property of the normal test suite, run on arbitrary bytes. No external
  checker is needed to build or to trust the code. See
  [Invariants](#invariants).
- **Errors name the rule.** Each refusal is a constructor of a sum type, and
  each has the reject string of the node (`bad-txns-vin-empty`), so that a
  caller can log what a node would log. The two refusals that only this
  library makes, about pinned commitments, are marked: `isNodeBlockReason`
  is `False` for them.
- **Tested against the nodes.** The test vectors of both nodes are run
  whole, and differential tests compare the verdicts with those of real
  nodes. See [Tests](#tests).

## Invariants

Some facts about the code are not rules of a node but conditions for the
code to be right at all: a reader of opcodes that never moves forward would
loop, a count of stack items that drifts from the stack would make
`OP_DEPTH` lie. Each such fact is enforced either by a type, so that a
program that breaks it does not compile, or by a QuickCheck property of
`test/Haskoin/Validation/InvariantSpec.hs`, run on arbitrary inputs with
the edges (bounds, short pushes, ends of scripts) generated on purpose.
A type is preferred; a property covers what a type cannot say.

| Invariant | Enforced by | Where |
|-----------|-------------|-------|
| `readOp` (Bitcoin Core) takes at least one byte | type | `OpResult` has hidden constructors; its count is built from the opcode byte plus a `Word32` (`BitcoinCore.Interpreter.Script`) |
| `readOp` takes at most what is left; the data of a push are the last bytes it took | property | `InvariantSpec`, reader of Bitcoin Core |
| `walkOps`, the loop of the interpreter of Bitcoin Core, ends in at most one step per byte, each step forward and inside the script | both | the type above; property `walkOps ends ...` |
| `isPushOnly` and `findAndDelete` (Bitcoin Core) end; `findAndDelete` takes out only whole copies | both | the type above; properties |
| `getScriptOp` (Bitcoin Cash) moves forward, stays inside the script, the data before the next position | property | `InvariantSpec`, reader of Bitcoin Cash |
| `scriptOps` and `findAndDelete` (Bitcoin Cash) end | property | `InvariantSpec` |
| The depth of a Bitcoin Cash stack equals its number of items | both | `Stack` is abstract (`BitcoinCashNode.Interpreter.Stack`); property over arbitrary sequences of operations |
| Pops and picks on a Bitcoin Cash stack answer `Nothing` exactly when it is too shallow, and change the depth by what they take | both | `Maybe` results; properties |
| A script number is read with one of the sizes of the node only | type | `NumSize` (4, 5), `NumberSize` (5, 8, 10,000) |
| A number is read only from bytes within its size | property | `decodeNum`, `decodeNumber`, `checkNumberEncoding` |
| `numToInt`, `clampInt32`, `toInt64Clamped` are in the range of `int32_t` or `int64_t` | type | they return `Int32`, `Int32`, `Int64` |
| ... and equal the clamped value, so a conversion never wraps | property | over the whole `Integer` domain, each bound and one off it |
| `toMoney` gives back its argument, in `[0, MAX_MONEY]`, so no fee wraps around | property | `InvariantSpec`, amounts |
| A level of a merkle tree is never empty | type | `NonEmpty` (`Haskoin.Validation.Merkle`) |
| Each level is half the one below, rounded up, so the climb to the root ends | property | `merkleLevelUp` |

`toMoney` keeps a plain `Word64` result rather than a type of money: the
fees it makes are fields of public results, so such a type would be
unwrapped at once at each of its four callers. The reader of Bitcoin Cash
gives the position after a step, as the node's iterator does, not the count
it took, so its forward step is a property rather than a type.

**What neither enforces.** Fixed-width arithmetic: that script numbers of
Bitcoin (`Int64`) never overflow, that the adaptive block size of Bitcoin
Cash (`Abla`) wraps where the node's `uint64_t` wraps, that the cost
counters of the Bitcoin Cash VM stay in range. These follow from the bounds
argued in the headers of their modules, and are covered by the vectors of
the nodes and the differential tests against them, not by a type or a
property. Nor does any of this show that the code computes what the nodes
compute: that is the job of the tests below.

## Bitcoin: how a transaction and a block are checked

The checks run in the order of Bitcoin Core 32.1, so that the first that
fails is the one the node reports, with its reject string.

### A transaction for the mempool

`acceptTransaction` of `Haskoin.Validation.BitcoinCore.Policy` answers what
`testmempoolaccept` answers for a transaction whose inputs are all in the
chain. It takes the settings of relay, where the chain stands for the next
block, and the coins that the transaction spends.

1. The transaction on its own: at least one input and one output, not too
   large, amounts in range, no input twice, and the coinbase rules.
2. It is not a coinbase.
3. Its form is standard: version, weight, input scripts that only push and
   are not too long, outputs of known forms, the `OP_RETURN` data, at most
   one dust output.
4. It is at least 65 bytes without its witness.
5. Its lock time has passed for the next block.
6. Every coin it spends exists, and its relative lock times (BIP 68) have
   passed.
7. Coinbase coins are 100 blocks deep, amounts are in range, and the inputs
   are worth at least the outputs.
8. Every coin it spends is of a known form, a P2SH redeem script has at most
   15 signature operations, and the witnesses are within the limits of
   relay. The input scripts that these rules look into are run by the
   interpreter.
9. A transaction with dust pays no fee; its signature operations are within
   the limit of relay.
10. Its fee meets the minimum relay fee; a version 3 transaction is small.
11. The script of every input, with the flags of relay. A failure here is
    `mempool-script-verify-flag-failed (...)`, with the message of the
    script error: the transaction may still be valid in a block.
12. The script of every input again, with the flags of a block, as the node
    does to fill its cache. It cannot fail where step 11 passed.

### A block

`validateBlock` of `Haskoin.Validation.BitcoinCore.Block` takes the network,
where the chain stands for the block, and the coins that it spends. The
header must have been validated already.

1. The block on its own: the Merkle root, no repeated tail in the tree, the
   size, one coinbase and first, each transaction on its own (step 1
   above), the legacy signature operations.
2. The block in its place: every transaction final, the height in the
   coinbase (BIP 34), the witness commitment, the weight.
3. The coins, transaction by transaction: no output already unspent where
   BIP 30 applies, coins that exist and are mature, amounts and fees in
   range, relative lock times, the signature operation cost; then what the
   coinbase may claim.
4. The script of every input, with the flags of a block. A failure is
   `block-script-verify-flag-failed (...)`, reported after every other
   refusal of the block, as a node with several cores reports it.

The checks of step 4 do not depend on each other. A caller can take them as
a list (`validateBlockWithoutScripts`, then `blockScriptChecks`), evaluate
them on several cores, and hand them to `runScriptChecks`. A caller with a
mempool passes the witness ids of the transactions whose scripts it has
verified to `validateBlockSkipping`, which does not run them again, as the
script cache of the node does.

## Bitcoin Cash: how a transaction and a block are checked

The steps below are those of the code, in its order, which is the order of
Bitcoin Cash Node 29.2.0: the first step that fails gives the reason.

The steps of a transaction below need no mempool. The mempool of the node,
with the steps that need one (conflicts, double-spend proofs, the fee of a
full mempool), is in [mempool-bitcoin-cash-node.md](mempool-bitcoin-cash-node.md).

### A transaction for the mempool

`acceptToMemoryPool` of `Haskoin.Validation.BitcoinCashNode.Policy`. The
caller gives the coins of the chain and of its own mempool, and the height
and median time past of the next block.

1. **The transaction alone.** It has inputs and outputs, is at most
   1,000,000 bytes, pays no negative amount and no more than 21 million
   coins, is not a coinbase, and spends no output twice.
2. **Relay form** (only when the policy asks for standard transactions,
   as the default does). Version 1 or 2, at most 100,000 bytes, input
   scripts of pushes only and at most 10,000 bytes, outputs of a known
   form (since May 2026 any locking script of at most 201 bytes is one), at
   most 223 bytes of data outputs, no dust.
3. **Lock time.** The lock time has passed for the next block, and the
   transaction is at least 65 bytes, of version 1 or 2.
4. **The coins.** Every coin is known (else `missing-inputs`: the node
   would keep the transaction as an orphan); relative lock times (BIP 68)
   have passed; coins of a coinbase are 100 blocks deep; the coins are
   worth at least the outputs.
5. **Relay form of the coins**: each coin spent has a locking script of a
   known form.
6. **Fee**: at least the minimum relay fee for the size.
7. **Tokens**: the CashTokens rules (no tokens out of nothing, no more
   fungible tokens out than in, valid prefixes).
8. **Scripts.** The script of each input runs, in order, with the flags of
   relay. A script that fails is run again with only the flags that a block
   also enforces: if it passes then, the reason is
   `non-mandatory-script-verify-flag (...)` and the peer is not punished;
   if not, `mandatory-script-verify-flag-failed (...)`. After each input
   the signature checks of the transaction are added up; over 3000, the
   transaction is refused there.

The result gives the fee, the size, the metrics of every input and the
virtual size by which a mempool orders transactions.

### A block

`validateBlock` of `Haskoin.Validation.BitcoinCashNode.Block`. The caller
gives the coins of earlier blocks, the height and the median time past of
the parent, and the state of the adaptive block size limit after the
parent.

1. **Structure.** The Merkle root matches and is not mutated; the first
   transaction, and only it, is a coinbase; each transaction passes step 1
   above.
2. **Context.** The transactions after the coinbase are in the canonical
   order (sorted by id); each is final at the height and median time past;
   the coinbase starts with the height (BIP 34).
3. **Size.** The block is no larger than its limit. The limit comes from
   the adaptive block size limit (ABLA): a control size that follows the
   sizes of past blocks, plus an elastic buffer that grows when blocks are
   full and shrinks slowly when they are not, both never below 16 MB on
   the main network, so the limit is at least 32 MB. The state after the
   block is part of the result, for the next block.
4. **Coins and tokens**, transaction by transaction: the coins exist
   (outputs of the same block included, in either order), are mature and
   cover the outputs; the fees add up within range; the token rules hold;
   relative lock times have passed.
5. **Coinbase amount**: no more than the subsidy and the fees.
6. **Scripts.** The script of every input runs with the flags of a block.
   Any failure is `blk-bad-inputs`. The signature checks count against
   3000 for each transaction and against the limit of the block (its size
   limit divided by 141).

The node runs step 6 in parallel. The library gives the script check of
every input as an independent value (`scriptChecks`), so that a caller can
do the same, and `finishBlock` reads them in order. `validateBlockCached`
skips the scripts of transactions the caller already checked, as the
script cache of the node does.

### The cost budget of an input

Since May 2025 each input has a budget, fixed before its scripts run and
proportional to the size of its input script plus 41 bytes: 800 units of
cost for each byte, and a number of hash iterations (3.5 for each byte in
a block, 0.5 in relay). Every opcode costs 100, pushing data costs its
length, each signature check 26,000, and each iteration of a hash 64 (192
in relay). A script that goes over its budget fails, however long its
loops. This is what makes loops (`OP_BEGIN`, `OP_UNTIL`) and functions
(`OP_DEFINE`, `OP_INVOKE`) of May 2026 safe: no script can run longer than
its own input pays for. Relay is stricter than a block, and the node
counts a script that only breaks the budget of relay as a mandatory
failure.

## The commitment to the coin set

Validation takes the coins from the caller, and blocks below the anchor
are not validated in full. A caller that loads a set of coins from
anywhere (a snapshot, another program, a backup) needs a way to know it is
the right one, and a caller that connects blocks wants to check its own
set now and then. For that the library pins a commitment to the coin set:
32 bytes that sum up the whole set, at the parent of the anchor and at a
few later heights.

The commitment is a multiset hash. Each coin is hashed alone, and the
hashes are combined by an operation that ignores the order and can be
undone: a product modulo a prime of 3072 bits (MuHash3072,
`Haskoin.Crypto.MuHash`) or a sum of points of the curve secp256k1 (the EC
multiset hash, `Haskoin.Crypto.EcMultiset`). Connecting a block removes
the coins it spends and adds those it makes, at the cost of the block
alone; undoing it does the opposite. A hash of the whole set in order
(`hash_serialized_3`) would have to read the whole set again for each
value, so it is not used.

Neither node enforces such a commitment, but each computes one in its
index of coin statistics (`-coinstatsindex=1`), so the values here can be
checked against a real node:

| Chain        | Hash             | What the node prints                          |
|--------------|------------------|-----------------------------------------------|
| Bitcoin      | MuHash3072       | `gettxoutsetinfo muhash <height>`, `muhash`   |
| Bitcoin Cash | EC multiset hash | `gettxoutsetinfo ecmh <height>`, `ecmh`       |
| Bitcoin Cash | MuHash3072       | `gettxoutsetinfo muhash_testing <height>`     |

A height in `gettxoutsetinfo` needs the index, synced to that height. The
value at a height is that of the set after connecting the block of that
height. `ecmh_pubkey` is the running state of the EC multiset hash, the 33
bytes that the library writes for it. The hex is the digest reversed, as
block hashes are printed (`commitmentToHex`).

`Haskoin.Validation.UtxoHash` keeps the commitment: `emptyUtxoHash`
chooses the hash of the `chain` of the network, `addCoin` and `removeCoin`
change it by one coin, `connectCoins` and `disconnectCoins` apply the
`CoinChanges` of a block (the same for both chains), `hashCoins` hashes a
whole set, and `utxoCommitment` gives the 32 bytes. The coins hashed are
those of the set of the node: no output that can never be spent, nothing
of the genesis block, and not the coinbases of blocks 91722 and 91812,
which the repeated coinbases of BIP 30 replaced (the header of the module
says how this fits the `CoinChanges` of those blocks).

### Pinned commitments

A network pins commitments in its field `utxoCommitments`: a list of
(height, block hash, commitment), where the commitment is that of the set
after connecting the block of that height, as the node prints it. A network
made by hand sets its own list. The header chain does not read it: the
work of the headers is checked as before, and a pinned entry is not a
checkpoint.

**At the anchor.** The entry that lets a caller start at the anchor is the
one at the parent of the anchor (`anchorParentHeight`, the height of the
anchor less one; 0 where the anchor is the genesis block, whose set is
empty and needs no entry). A caller that loads a snapshot of the coins
there hashes it (`hashCoins`, a strict fold over the coins in any order,
so the coins can be streamed from a file or a database; `hashUtxoMap` for a
set in memory) and asks `anchorStateFromSnapshot`: the snapshot is checked
against the entry, and the state to validate the anchor is that of
`anchorState` (with the state of the adaptive block size limit that
`Haskoin.Validation.Anchor` pins, on Bitcoin Cash) carrying the hash.
`verifySnapshot` checks a snapshot at any pinned height. The failures are
distinct: no entry pinned at that height (`NoPinnedCommitment`), a set
that differs (`SnapshotMismatch`, with the value pinned and the value of
the set), or no known state of the size limit at the anchor of a network
of Bitcoin Cash made by hand (`NoAnchorState`; the caller then checks with
`verifySnapshot` and gives the state itself).

**While connecting blocks.** Carrying the hash is a choice of the caller,
since it costs about 4 µs (MuHash3072, Bitcoin) or 19 µs (the EC multiset
hash, Bitcoin Cash) for each coin spent or made: `withUtxoHash`
adds it to a `ChainState`, from `emptyUtxoHash` after the genesis block or
from a snapshot. `processBlock` and its variants then update it with every
block, below the anchor too (so that a caller that replays from the
genesis block checks itself at the parent of the anchor), and at a pinned
height refuse the block if the block is not the pinned one
(`PinnedBlockMismatch`) or the set differs (`PinnedCommitmentMismatch`).
These refusals come after every rule of the node, scripts included, and
are not reasons of a node: `isNodeBlockReason` is `False` for them, and
`invalidBlockReason` gives `pinned-block-mismatch` and
`utxo-commitment-mismatch`. `undoBlockState` carries the hash back when a
block is undone. Without the hash, nothing is checked and nothing costs
more.

**Which heights.** The parent of the anchor; every multiple of 50,000
above the anchor; on the networks of Bitcoin, the heights of the
assumeutxo snapshots of Bitcoin Core 32.1 (`m_assumeutxo_data` of
`kernel/chainparams.cpp`); all at least 1,000 blocks below the tip of the
node they are read from. 50,000 blocks is a little under a year on both
main networks: a caller that replays meets a check about once a year of
chain, at the cost of one commitment (a modular inverse, under 20 µs) each, and the list
grows by one entry a year. 1,000 blocks below the tip no reorganisation
reaches, and the index of the node has long passed. The snapshots of
Bitcoin Core are there so that a later reader of the snapshot files of
`dumptxoutset` (whose own hash is `hash_serialized_3`) can check the coin
set of such a snapshot against a pin of this library too, and carry it
forward. Bitcoin Cash Node has no such snapshots.

**The values: filled for the two main networks and testnet4.** They were
read on 2026-12-01 with `scripts/utxo-commitments.sh` from one node of each
chain with `-coinstatsindex=1` (Bitcoin Core 32.1 and Bitcoin Cash Node
29.2.0 for the main networks), each from one node only. A second check of
the machinery, not of these heights: the Bitcoin value at 978,277, the end
height of the bootstrap of haskoin-store, was reproduced independently by
that bootstrap from the block files of the node. The testnet4 values were
checked one by one on 2026-12-02: the tool `haskoin-node-files hash`
computed each again from the node's block and undo files (height 0 is the
empty set) and every one was equal, as was the block hash at each height.
Bitcoin Cash has only the
parent of its anchor so far. The lists of the two testnet3 networks are
still empty: no node was at hand. Nothing here may be written by hand or
computed another way. Where a list is empty, `anchorStateFromSnapshot` and
`verifySnapshot` refuse every snapshot but those of a genesis block
(`NoPinnedCommitment`), and `processBlock` checks nothing, whether or not
the caller carries the hash. `PinnedSpec` checks that the mainnet lists are
well formed (heights strictly increasing, the parent of the anchor first)
and that each assumeutxo height of Bitcoin carries the block hash of
`Haskoin.Validation.BitcoinCore.Assumeutxo`.

| Network          | Heights to pin                                         | Values        |
|------------------|--------------------------------------------------------|---------------|
| Bitcoin          | 709,631; 750,000, 800,000, ...; the snapshots of Core  | filled (11)   |
| Bitcoin testnet3 | 2,011,967; 2,050,000, 2,100,000, ...; the snapshots    | to be filled  |
| Bitcoin testnet4 | 0; 50,000, 100,000; the snapshots 90,000 to 150,000    | filled        |
| Bitcoin Cash     | 951,144; 1,000,000, ...                                | 951,144 only  |
| BCH testnet3     | 1,710,482; 1,750,000, 1,800,000, ...                   | to be filled  |
| BCH testnet4     | 305,847; 350,000, 400,000, ...                         | 305,847 only  |
| both regtests    | none: each regtest chain is made by its user           | none          |

The snapshots of Bitcoin Core 32.1, with their block hashes in the
script: 840,000, 880,000, 910,000, 935,000 and 965,000 on the main
network; 2,500,000, 4,840,000 and 5,125,000 on testnet3; 90,000, 120,000
and 150,000 on testnet4. The anchor of testnet4 is the genesis block,
whose set is empty: `verifySnapshot` knows it without an entry.

**How to produce them.** On a node of the network with
`-coinstatsindex=1`, its index synced:

```
scripts/utxo-commitments.sh btc bitcoin-cli -datadir=/srv/bitcoin
```

prints the entries, checked (the chain of the node, the anchor at its
height, the block hash of each answer, those of the snapshots of Bitcoin
Core), as the Haskell of the field: paste them in place of
`utxoCommitments = []` of that network in `Haskoin.Network.Constants`.
`INTERVAL`, `MARGIN`, `ANCHOR` and `SNAPSHOTS` change the heights, for a
network made by hand. `scripts/utxo-commitments-test.sh` tests the script
against recorded answers of a regtest node of each chain, kept in
`data/utxo-commitments/`.

**How to check them.** Anyone with a node of their own runs the same
script and compares, or asks `gettxoutsetinfo muhash <height>` (Bitcoin)
or `gettxoutsetinfo ecmh <height>` (Bitcoin Cash) for each entry. A value
should be checked against a second node, of another operator, before it
is pinned.

**What a match proves.** A coin set with the pinned value is the set that
the value was computed from, at that block, by whoever pinned it (for the
networks of the library, its maintainers, checkable by anyone against
their own node with the script), unless the hash is broken. It does not
prove that the set is the result of valid blocks; that rests on whoever
pinned it and on the work of the chain above it. It says nothing about a
set at another height. It is a convention of this library, not a rule of
either chain.

## Starting without a replay

A program that indexes a chain (Haskoin Store) normally replays it from
the genesis block, because an input names the coin it spends and nothing
more. The library offers two ways to start without that replay: from a
**snapshot** of the coin set at one block, and from the **files of a
node**, whose undo records make every block self-contained. The modules
are `Haskoin.Validation.Snapshot` (with the compact forms of a coin in
`Haskoin.Validation.Snapshot.Compress` and the constants of Bitcoin Core in
`Haskoin.Validation.BitcoinCore.Assumeutxo`) and
`Haskoin.Validation.NodeFiles`. All of them are pure: the caller opens the
files and feeds the bytes.

### A snapshot of the coin set

A snapshot is the coin set after one block (its *base*), written as one
file: a header (the magic bytes `utxo` and 0xff, a version, the magic of
the network, the hash of the base block, the number of coins) and the
coins grouped by transaction, each in the compact form of the node's
database. It is read as a stream: `feedSnapshot` takes the file in chunks
of any size and gives back the coins of each chunk, keeping only the coin
it is in the middle of, the counts and the running hashes (`readSnapshotC`
is the same as a conduit). A snapshot of the main network of Bitcoin is
about 10 GB and 180 million coins; `scripts/snapshot-memory.sh` writes and
reads one of 3 million coins with a heap of 64 MB.

**On Bitcoin** the format is that of `dumptxoutset` and `loadtxoutset` of
Bitcoin Core 32.1, byte for byte, and the reader makes every check of
`PopulateAndValidateSnapshot` in its order (wrong magic, version or
network, a base block the node does not know, a transaction with more
coins than are left, a coin above the base height or out of the money
range, a file cut short or with bytes left over). `verifyBitcoinSnapshot`
then compares `hash_serialized_3` of the coins with the constant of
Bitcoin Core for the base block (`m_assumeutxo_data`: heights 840,000,
880,000, 910,000, 935,000 and 965,000 on the main network, and those of
testnet3, testnet4 and regtest), exactly as `loadtxoutset` does. Where the
library also pins a MuHash at that height, it is checked too; where none
is pinned the result says `NoPinAtHeight`, and that is not a failure. One
check is added to those of the node: the coins must be in the order of its
database (`NotInNodeOrder`). The node writes them so; its hash is over
that order, and only a file in that order hashes in one pass to its value.

**On Bitcoin Cash** the node has no snapshot of its own: Bitcoin Cash Node
29.2.0 has no RPC to dump or load one, no assumeutxo data, and no fast
sync (only the coin statistics index, `gettxoutsetinfo ecmh`, and the
serialization of a coin for a future UTXO commitment in
`utxosync/primitives.h`, which only the index uses). The library offers
its own: the same container with a version of its own (0xbc01, which
Bitcoin Core refuses), the network magic of Bitcoin Cash, the state of the
adaptive block size limit after the base block (which no coin set can
give, and the next block needs), and the coins as Bitcoin Cash Node stores
them, scripts with their token prefix. `verifyCashSnapshot` checks the EC
multiset hash of the coins against the commitment that the library pins
at the base height, and the state of the size limit against the one
pinned next to it (`pinnedAblaState`: today only at the parent of the
anchor; like the commitments, the values of later heights are to be
filled, from the `ablastate` that `getblockheader` prints).

### What is trusted

| Check | Trusted value | Who stands for it |
|-------|---------------|-------------------|
| `verifyBitcoinSnapshot` | `hash_serialized_3` of Bitcoin Core | the reviewed source of Bitcoin Core |
| the pin on Bitcoin, if any | the MuHash pinned by the library | its maintainers, checkable by anyone |
| `verifyCashSnapshot` | the EC multiset hash and size limit pinned | its maintainers, checkable by anyone |
| `verifyCashSnapshotAgainst` | values the caller read from its node | the caller alone |

The result, a `SnapshotStart`, says which of these it rests on (`trust`):
`TrustNodeConstant`, `TrustLibraryPin` or `TrustCaller`. A snapshot checked
against values that the caller gave cannot be taken for one checked
against the library: the function has another name, and the result
another trust. At a height that the library does not pin,
`verifyCashSnapshot` refuses the snapshot.

A match proves that the file is the coin set that the trusted value was
computed from, unless the hash is broken. It does not prove that the
blocks up to the base were valid. **The blocks from the anchor to the base
block are then not validated by the program at all**, as Bitcoin Core does
not validate them after `loadtxoutset` until its background validation has
replayed them. A program that wants them validated replays them later, or
uses the files of a node (below).

### Bootstrapping from a snapshot, step by step

1. Sync the headers (`Haskoin.Block.Headers.connectBlocks`), which checks
   their work.
2. Read the snapshot (`readSnapshotC` with `defaultReadOptions net`, or
   `newSnapshotReader` and `feedSnapshot`), storing the coins as they
   come, in the order of the node's database.
3. Verify: `verifyBitcoinSnapshot net summary` or `verifyCashSnapshot net
   summary`. Check that the header chain holds `blockHash` at `height` on
   its best chain. If verification fails, drop the coins stored.
4. Connect the blocks from `height + 1` with `processBlock` from the
   `state` of the result. It carries the running hash of the coins (and on
   Bitcoin Cash the state of the size limit), so every later pinned height
   is checked as the chain grows.

The running hash costs about 4 µs a coin on Bitcoin (MuHash3072, whose
products are done in `cbits/muhash.c`) and 19 µs on Bitcoin Cash (the EC
multiset hash, nearly all in libsecp256k1), on the release build. The
option `utxoHash = False` leaves it out on Bitcoin, and then neither the
pin nor later pinned heights are checked; `parallel = n` hashes the chunks
on other cores (both hashes ignore order and combine).

### Making a snapshot

On Bitcoin, with Bitcoin Core 32.1, at the tip or at a height of the past:

```
bitcoin-cli -rpcclienttimeout=0 dumptxoutset utxo.dat latest
bitcoin-cli -rpcclienttimeout=0 -named dumptxoutset utxo.dat rollback=935000
```

The second rolls a copy of the coin set back to that block, in a
temporary database (the chain of the node stays as it is), and needs the
undo data of the blocks above it: not a pruned node. A relative path is in
the data directory of the network. The answer gives `txoutset_hash`, the
value that `verifyBitcoinSnapshot` compares.

On Bitcoin Cash, the library writes the file from any stream of coins in
the order of the node (`writeSnapshotC`, or `newSnapshotWriter` and
`writeSnapshotCoin`): a synced Haskoin Store, or a replay. A tool that
reads the coin database of a stopped node is left out on purpose: the
block and undo files below give the same coins, in formats that are
simpler and stable, and need no LevelDB.

### From the files of a node

A node that is not pruned keeps every block (`blocks/blk*.dat`) and, for
each block it connected, the coins the block spent (`blocks/rev*.dat`).
With its undo record each block is complete by itself: its spent coins
with their amount, script, height and coinbase flag, so blocks can be read
in any order and on every core, with no lookup in a coin set.
`Haskoin.Validation.NodeFiles` reads both kinds of files of both nodes
(the differences are in its header: Bitcoin Cash Node frames its records
with a disk magic of its own and masks nothing; Bitcoin Core masks with
the key of `blocks/xor.dat`), walks their records (`blockRecords`,
`undoRecords`), checks an undo record against the parent of its block
(`checkUndo`), decodes it (`decodeUndo`), and gives the `CoinChanges` of a
block from its undo data (`blockUndoChanges`) and a view of its spent
coins (`undoView`) for `processBlock`, which then validates the block with
no coin set.

What the files do not say, and the caller must handle: the blocks are in
the order they arrived and stale blocks are among them, so the chain comes
from the header chain of the caller; the genesis block has no undo record;
an undo record does not name its block (two blocks with the same parent
and a coinbase only share the record `00`), so "has an undo record" is not
"was connected"; a file ends in reserved zeros, or in a partial record
while the node writes it, or after a crash in bytes that are no record
(the walk says which); undo data of a data directory synced before Bitcoin
Core 0.15 and never reindexed has no height for most coins, and
`blockUndoChanges` refuses it (`HeightUnknown`), since such a coin cannot
be hashed into the coin set.

The node need not be stopped: the files are only read, and a reader that
walks every undo file first and the block files after sees each block of
an undo record with all its ancestors (the node writes a block before it
connects it, and connects it after its parent). A record being written may
be partial; its checksum or the hash of its header then fails, and it is
read again later. Stopping the node first is the simple safe way.

**The map of the chain.** `Haskoin.Validation.NodeFiles.ChainMap` turns
the walks into the main chain, on both chains: `linkBlocks` links the
blocks from the first block of the network (a table of the block files
joined with `mconcat`), `pairByOrder` pairs the records of an undo file
with the blocks of its block file by order when all those blocks are on
one chain, and `pairByChecksum` by the checksum otherwise (two rival
blocks with the same parent and count of transactions whose records
differ are a `Doubt`, which the reader settles by the undo data);
`bestChain` takes the chain with the most work whose blocks all have an
undo record, and `chainTo` the chain of the node's best block, which is
right also during a reorganisation or after `invalidateblock`. Every block
is a row of packed arrays: a made-up chain of a million blocks in 5,883
files holds 260 bytes a block once mapped (live after a collection) and is
built in under 4 seconds with a heap of 512 MB
(`scripts/chainmap-memory.sh`, release build). The module header gives
the facts about the node that the pairing rests on, and what it cannot
tell. It is a port of haskoin-indexer.

**What the files prove.** The multiset hashes ignore order and combine
(`UtxoDelta`), so the hash of the coins created by a range of blocks less
the coins their undo records say they spent is the change of the coin set
over that range (`rangeDelta`). Applied to a trusted commitment at the
start of the range it must give the commitment at its end; an undo record
that lied about one coin (its amount, script, height or flag) gives
another value. A match proves the multiset of coins; it does not prove
that the scripts were valid. For that, the caller runs `processBlock` with
`undoView` on the same data, above the anchor, which needs no coin set
either (on Bitcoin Cash the state of the size limit is carried from block
to block, which needs the sizes of the blocks only).

Over a whole chain the delta is every coin ever made and spent: 7.6
billion operations of the hash on the main network of Bitcoin, hours of
work. It is the tool for a range of blocks (from a pinned height to a
later one) and for tests. A whole import is checked by hashing the coin
set it ends with, at its last height, against a pinned commitment or the
node's `gettxoutsetinfo`, and by checking each coin of each undo record
against the output that it spends.

How Haskoin Store would use it: walk the undo files and then the block
files of the node; map the main chain (`chainTo` with the node's best
block, checked against its own header chain); read the
blocks of that chain with their undo records, on every core, writing each
transaction with its spent coins and no lookup; keep the coins not spent;
hash that set at the last height and compare it with a pinned commitment
or the node's `gettxoutsetinfo`; then follow the chain with `processBlock`
from there.

## Tests

The specs of validation are under `test/Haskoin/Validation/`, one folder for
each chain, and run with the rest (`haskell-dev test Validation`, or
`stack test`). They are of these kinds.

**The test vectors of the nodes**, in `data/`, run whole:

| Chain        | Files                                         | What they hold                                |
|--------------|-----------------------------------------------|-----------------------------------------------|
| Bitcoin      | `core_script_tests.json`                      | scripts with their flags and expected errors  |
| Bitcoin      | `core_tx_valid.json`, `core_tx_invalid.json`  | transactions, rules and scripts               |
| Bitcoin      | `sighash.json`, `bip341.json`                 | signature digests, Taproot                    |
| Bitcoin      | `taproot_mainnet_spends.json`                 | Taproot spends of the main network            |
| Bitcoin Cash | `bchn_script_tests.json`, `bchn_sighash.json` | scripts and digests of the node               |
| Bitcoin Cash | `bchn_tx_valid.json`, `bchn_tx_invalid.json`  | transactions, rules and scripts               |
| Bitcoin Cash | `bchn_vmb_sample.json`                        | a sample of the VMB vectors of libauth (2026) |
| Bitcoin Cash | `bchn_bigint_*_tests.json`                    | the arithmetic of large numbers               |
| Bitcoin Cash | `bchn_abla_test_vectors.json`                 | the adaptive block size limit                 |
| Bitcoin      | `core_mainnet_blocks.json`                    | mainnet blocks, with every coin they spend    |
| Bitcoin Cash | `bchn_mainnet_blocks.json`                    | mainnet blocks, with every coin they spend    |

Three sets are too large to ship, and run only when the environment names
where they are; without it their tests are pending and say why:

- `HASKOIN_CORE_SCRIPT_ASSETS`: the file `script_assets_test.json` of the
  `qa-assets` repository of Bitcoin Core (`unit_test_data`), run with every
  set of consensus flags.
- `HASKOIN_BCHN_SOURCE`: a checkout of Bitcoin Cash Node 29.2.0. The tests
  read from its `src/test/data` the whole VMB packs of libauth and
  `bigint_test_vectors.json`.

**Differential tests against the nodes.** Sixteen specs of validation start regtest
nodes in containers with rootless [Podman](https://podman.io/), and compare
the verdict and the reject string of the library with those of the node:
`testmempoolaccept` for a transaction, `getblocktemplate` in proposal mode
for a block (it runs every rule of a block but the proof of work), and
`submitblock` for a mined block. The README of the package says how to run
them, and how to leave them out.

- Bitcoin Core 32.1: `CoreSpec` and `CoreScriptSpec` (the rules without
  scripts, then a spend of every standard kind of output, good and broken),
  `Mempool.NodeSpec` and `Mempool.PoolCoreSpec` (the relay rules and the
  eviction of the mempool), `AuditSpec` and
  `AuditScriptSpec` (below), `FuzzSpec` (below), `SnapshotSpec` (snapshots
  and the files of the node) and `UtxoHashSpec`.
- Bitcoin Cash Node 29.2.0: `NodeSpec` (the scenarios of `ScenarioSpec`),
  `MempoolNodeSpec` (its mempool), `AuditNodeSpec` (the verdicts of the
  audit, asked again), `RegtestHeightsSpec` (each rule that its regtest
  starts late, below, at and above its height), `FuzzSpec`, `SnapshotSpec`
  and `UtxoHashSpec`.

Five more specs outside validation start a node too: `PsbtSpec` (Bitcoin
Core), `Network.AddrMan.NodeSpec`, `Network.TransportCoreSpec` and the two
`Network.Protocol.*DiffSpec`. Twenty-one in all.

The `UtxoHashSpec` of each chain checks the commitment at every height of a
chain, before and after its blocks are undone, against `gettxoutsetinfo`.

**The audit of the rules of Bitcoin**, `AuditSpec` and `AuditScriptSpec`:
random scripts in eleven kinds of output, the limits of a transaction and
of a block each at and above it, bytes changed at random in the place of a
transaction, and the count of signature operations of random scripts, all
compared with the node, and models of the script numbers and of the reader
of opcodes. [audit-bitcoin-core.md](audit-bitcoin-core.md) says what was
compared, how, and what was found.

**A differential fuzzer** generates cases by the grammar of transactions,
scripts and blocks, funds their coins on the node, and compares the answers
of both sides for each: 1,000 cases of each kind and chain in the test
suite (the `FuzzSpec` of each chain), and long runs from
`scripts/fuzz.sh`. See [fuzzing.md](fuzzing.md): what it generates, what it
compares, the rules that exclude a difference, and how to run a case again.

**Unit tests** of each rule, ported from the unit tests of the nodes or
written at each limit (`EdgeSpec`, `InterpreterEdgeSpec`), and of the
entry, the anchor, the pinned commitments and the multiset hashes
(`ValidationSpec`, `AnchorSpec`, `PinnedSpec`, `UtxoHashSpec`,
`Haskoin.Crypto.MultisetHashSpec`), and of hybrid validation on both
chains (`HybridSpec`: a bad script refused with the tip 100 blocks above,
accepted with 101; a block that breaks a rule of no script refused at
every depth).

**The files of a node.** `NodeFiles/ChainMapSpec` maps the chain of the
block and undo files of a regtest node of Bitcoin Core 32.1, with its
reorganisations and stale blocks, kept in `data/regtest` (from
haskoin-indexer; its README says what each file holds and where each case
is), against the node's own description of its chain. The `SnapshotSpec`
of each chain maps the files of the node it runs in Podman, after a
reorganisation, against the node's best chain and its replay.

## The audit of the Bitcoin Cash rules

[audit-bitcoin-cash-node.md](audit-bitcoin-cash-node.md) records an audit of
the port of Bitcoin Cash Node 29.2.0: every check of the node set beside the
Haskell that makes it, and 1,541 transactions and blocks at the edges of the
rules, each with the verdict that a real node gave for it. It found three
differences, now all fixed, and it says what it could not settle
against a node. Two specs keep it alive: `BitcoinCashNode.AuditSpec` holds
the library to the recorded verdicts (`data/bchn_audit_verdicts.json`) and
runs properties that set two paths against each other, and
`BitcoinCashNode.AuditNodeSpec` asks the node again, in Podman.

The third difference, the rules that the regtest of the node starts late,
is now fixed too: see
[The regtest of Bitcoin Cash](#the-regtest-of-bitcoin-cash-rules-that-start-late).

## Checked against mainnet

Until December 2026 the readers of the node files and the hashes of the
coin set had only met regtest chains. On 1 December 2026 they were run
over the files of two unpruned main-network nodes on one server (4
cores, NVMe storage), each run limited to 2 cores and 16 GB:
**Bitcoin Core 32.1** and **Bitcoin Cash Node 29.2.0**, both running and
writing while they were read.

The program is `haskoin-node-files`, of this package (`tools/`), built
only with the cabal flag `tools` (`stack build --flag haskoin-core:tools`),
so that users of the library never build it. It uses the public API of
the library only. Its logic is in `tools/lib/NodeFilesTool.hs`, which the
test suite compiles and runs on `data/regtest` (`NodeFiles/ToolSpec`).

```
haskoin-node-files map NETWORK FOLDER [--tip HASH]
haskoin-node-files hash NETWORK FOLDER FROM TO [--jobs N] [--tip HASH]
    [--start FILE] [--out FILE] [--expect HEX]
```

`map` walks every undo file, then every block file, links the blocks and
pairs the undo records (the map of the chain above), and prints what it
found and the tip; with `--tip` (the node's `getbestblockhash`, asked
first) it takes the chain to that block and says whether `bestChain`
agrees. `hash` builds the map, then reads every block of the main chain
of heights FROM+1 to TO with its undo record (`readBlock`, `readUndo`,
`decodeUndo`, `blockUndoChanges`, which checks the Merkle root and one
coin for each input), hashes the change of each block (`utxoDelta`) on N
threads, one block file at a time for each, combines the changes in any
order, applies them to the state after FROM (the empty set for 0; else
the file that the range before wrote with `--out`), and prints the
commitment at TO; `--expect` compares it with the node's
`gettxoutsetinfo muhash TO` (Bitcoin) or `gettxoutsetinfo ecmh TO`
(Bitcoin Cash). The memory is that of the map and of one block for each
thread, whatever the range.

### The map

| Chain        | Files       | Blocks  | Undo records | Main chain to | Stale | Ahead | Paired by order | Time  | Peak memory |
|--------------|-------------|---------|--------------|---------------|-------|-------|-----------------|-------|-------------|
| Bitcoin      | 5,896 + 5,896 | 978,345 | 978,344    | 978,344       | 0     | 0     | every file      | 257 s | 0.97 GB     |
| Bitcoin Cash | 1,633 + 1,633 | 979,800 | 979,798    | 979,798       | 0     | 1     | every file      | 153 s | 1.01 GB     |

Both tips are the node's best block, asked just before, and `bestChain`
found the same block without it. The block ahead of the chain of Bitcoin
Cash is block 979,799, which the node wrote between the question and the
walk of its block files (`getblockcount` gave 979,799 just after). No
block was unlinked or in the files twice, no undo record was in doubt or
without a block, and the order paired every undo file: neither node had a
stale block in its files (both were synced from scratch). The time is
mostly the walks (110 s and 144 s on Bitcoin for the undo and the block
files, one read of a few bytes for each record); linking and pairing take
3 s.

### The commitment to the coin set

Every range so far gave the node's value. Each row is one job (2 threads),
after the map (about 4 minutes, not counted in the seconds); "Coins" is
coins created plus coins spent, the operations of the hash.

| Chain | Heights | Transactions | Coins | MB read | Seconds | Blocks/s | MB/s | Coins/s | Peak GB | Commitment | Node |
|-------|---------|--------------|-------|---------|---------|----------|------|---------|---------|------------|------|
| btc | 0 to 100,000 | 216,576 | 323,022 | 66 | 9 | 11,127 | 7.3 | 35,942 | 1.5 | `86aa993b32b9df2a…` | EQUAL |
| bch | 0 to 100,000 | 216,576 | 323,022 | 66 | 13 | 7,932 | 5.2 | 25,623 | 1.3 | `2b9150aca9b9c37f…` | EQUAL |
| btc | 100,000 to 200,000 | 7,100,119 | 24,439,624 | 3,499 | 207 | 484 | 16.9 | 118,312 | 2.9 | `169c05b5de13ef28…` | EQUAL |
| btc | 200,000 to 300,000 | 31,147,093 | 133,523,478 | 17,583 | 1,088 | 92 | 16.2 | 122,703 | 2.7 | `fc15451c76ea4c52…` | EQUAL |
| btc | 300,000 to 350,000 | 25,496,924 | 130,248,277 | 16,919 | 1,074 | 47 | 15.8 | 121,272 | 2.7 | `21a0f0ea2537b491…` | EQUAL |
| btc | 350,000 to 400,000 | 48,517,053 | 250,138,140 | 31,087 | 2,069 | 24 | 15.0 | 120,900 | 3.1 | `95bce37e94e93fdf…` | EQUAL |

The range to 100,000 holds the two repeated coinbases of BIP 30 (blocks
91722 and 91812, repeated by 91842 and 91880): the tool met all four on
both chains, and the commitments match, so the handling of
`isBip30Unspendable` agrees with both nodes. No undo record of the old
format (before 0.15) was met. The coins set the throughput, about
120,000 a second on 2 cores whatever the size of the blocks, so the
blocks a second fall as blocks grow (11,000 at first, 24 from 350,000 to
400,000). At that rate the 7.6 billion coin operations of the whole main
chain of Bitcoin take about 17 hours on 2 cores.

**Not yet checked** (the runs stopped on 1 December 2026, to resume
later): Bitcoin above 400,000 (the coin statistics index of the node was
near 600,000 and growing), Bitcoin Cash above 100,000 (index near
410,000), so neither the fork of 2017, nor SegWit (from 481,824), Taproot
or tokens.
