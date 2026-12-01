# Validation of transactions and blocks

This folder explains how haskoin-core decides whether a transaction or a
block is valid, and why it is built the way it is. It is written for a reader
who knows Bitcoin but has not read this code.

## What it does

A full node accepts a transaction only after it has run the script of every
coin the transaction spends, and a block only after it has done so for every
transaction in it. haskoin-core does the same, as a library of pure
functions: you hand it a transaction or a block, the coins it spends and a
few facts about the chain, and it answers `Right` or the reason of the
refusal. It reads no disk and no network, and keeps no state.

It follows two reference nodes, and nothing else:

| Chain        | Reference node    | Version |
|--------------|-------------------|---------|
| Bitcoin      | Bitcoin Core      | 32.1    |
| Bitcoin Cash | Bitcoin Cash Node | 29.2.0  |

Each rule is a port of the function of the node that enforces it, and its
comment names that function. Where a BIP or a specification and the node
disagree, the node wins: the node is what the network runs.

## Only the rules of today

A node carries every rule the chain ever had, with the height where each
began. This library carries only the rules that a transaction or a block
meets today:

- Bitcoin: everything up to and including Taproot (BIP 341 and 342).
- Bitcoin Cash: everything up to and including the upgrade of May 2026.

Blocks older than those rules are not validated in full. Each network has an
**anchor**: the first block that was mined under the rules of today. The
library takes a block below the anchor on two proofs only: its header has
the work the difficulty rules ask for, and the chain it belongs to reaches
the anchor, whose hash is a constant of the library. Its transactions are
applied to the set of unspent coins without running a script. A block at or
above the anchor is validated in full.

This is the same trust a node places in its `assumevalid` block and its
checkpoints, moved to one fixed place. What it saves is the port, and the
upkeep, of twelve years of rules that nothing new can meet. What it costs:
the library cannot tell a valid old block from an invalid one with valid
work that leads to the anchor. No such chain exists, since the anchor is
buried under years of work.

The difficulty rules are all kept, from the first block: without them the
work of a chain cannot be checked.

The script interpreter still has the switches of the node (its "script
flags"), one by one, although most are always on today. The test vectors of
the nodes need them: they test one rule at a time by turning the others off.
Only two sets of switches are meant for use: the one a node applies to a
block, and the stricter one it applies to a transaction it relays.

## Two sets of rules: blocks and relay

A node refuses to relay some transactions that it accepts in a block (its
"policy", or "standardness"). The library has both:

- **Block rules** ("consensus"): what makes a block invalid for every node.
- **Relay rules**: what a node with default settings refuses to take into
  its mempool. A transaction to publish must pass these. They do not include
  the rules that need a mempool: the fee rate against the pool, conflicts,
  replacement, and limits on chains of unconfirmed transactions.

## Layout

```
Haskoin.Validation                          one entry for both chains
Haskoin.Validation.Common                   coins and chain facts
Haskoin.Validation.Anchor                   the anchor of each network
Haskoin.Validation.BitcoinCore.Interpreter  the script interpreter
Haskoin.Validation.BitcoinCore.Transaction  block rules of a transaction
Haskoin.Validation.BitcoinCore.Policy       relay rules of a transaction
Haskoin.Validation.BitcoinCore.Block        rules of a block
Haskoin.Validation.BitcoinCashNode.*        the same four, for Bitcoin Cash
```

The two chains do not share an interpreter. They began as one program, and
have since grown apart: Bitcoin added the witness and Taproot; Bitcoin Cash
added large numbers, a cost budget for each input, tokens, opcodes that read
the transaction, loops and functions. One interpreter with a switch at every
difference would match neither node line for line, and matching the node
line for line is how this code is reviewed. So each interpreter is a port of
one file, and can be read side by side with it.

## Design choices

- **Pure code.** Every function is a pure function to `Either`. The caller
  fetches the coins; the library does not know where they are kept. This is
  what lets Haskoin Store, a wallet or a test call the same code.
- **No partial functions.** No `head`, no `error`, no incomplete pattern.
  A value with a limit (a stack of at most 1000 items, a number of at most
  4 bytes, an amount of at most 21 million coins) has a type that can only
  be built within the limit.
- **Liquid Haskell** checks, at compile time and only when asked, the limits
  that types alone do not show. See `liquid-haskell.md`.
- **Tested against the nodes.** The test vectors of both nodes are run
  whole. Where the vectors of a node are too large to ship, the tests take
  the folder of a checkout of the node from the environment.
- **Errors name the rule.** Each refusal is a constructor of a sum type,
  and each has the reject string of the node (`bad-txns-vin-empty`), so that
  a caller can log what a node would log.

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

What needs a mempool (conflicts, replacement, packages, the fee rate of a
full mempool) is left to the caller.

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
virtual size by which a mempool orders transactions. The rules that need
the mempool itself (conflicts, the fee rate a full mempool asks) are left
to the caller.

### A block

`validateBlock` of `Haskoin.Validation.BitcoinCashNode.Block`. The caller
gives the coins of earlier blocks, the height and the median time past of
the parent, and the state of the adaptive block size limit after the
parent.

1. **Structure.** The merkle root matches and is not mutated; the first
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
32 bytes that sum up the whole set, at the anchor and at a few later
heights.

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

The value at a height is that of the set after connecting the block of
that height. `ecmh_pubkey` is the running state of the EC multiset hash,
the 33 bytes that the library writes for it. The hex is the digest
reversed, as block hashes are printed (`commitmentToHex`).

`Haskoin.Validation.UtxoHash` keeps the commitment: `emptyUtxoHash`
chooses the hash of the network, `addCoin` and `removeCoin` change it by
one coin, `connectBitcoinBlock` and `connectBitcoinCashBlock` (and their
`disconnect` twins) apply the coins that the block functions of each chain
report, and `utxoCommitment` gives the 32 bytes. The coins hashed are
those of the set of the node: no output that can never be spent, nothing
of the genesis block, and not the coinbases of blocks 91722 and 91812,
which the repeated coinbases of BIP 30 replaced. The tests compare the
value at every height of a regtest chain with each node, before and after
undoing its blocks.

What the commitment proves: a coin set with the pinned value is the set
that the value was computed from, at that block, by whoever pinned it,
unless the hash is broken. It does not prove that the set is the result
of valid blocks; that rests on whoever pinned it and on the work of the
chain above it. It is a convention of this library, not a rule of either
chain.
