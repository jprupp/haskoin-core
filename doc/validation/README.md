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
