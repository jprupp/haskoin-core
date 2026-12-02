# The differential fuzzer of validation

The test vectors of the nodes and the specs written by hand check the rules
that someone thought of. The fuzzer checks the others: it generates cases by
the thousand, asks a real node and the library about each, and reports every
case where the two answer differently, shrunk to a small one. The node is the
oracle: whatever it answers is right, and the library must answer the same,
verdict and reason.

It runs against the same nodes as the other differential tests (Bitcoin Core
32.1 and Bitcoin Cash Node 29.2.0, on regtest, in Podman, see
[README.md](README.md#tests)), and it is part of the test suite: a short run
of a fixed seed in every `haskell-dev test`, and long runs from one command.

## How to run it

```sh
scripts/fuzz.sh core mempool 100000          # 100,000 transactions through testmempoolaccept
scripts/fuzz.sh bchn block 20000 7           # 20,000 blocks, seed 7
scripts/fuzz.sh core all 50000 3             # every kind, one after the other
scripts/fuzz.sh core mempool 1 7 1234        # case 1234 of seed 7, alone
```

The arguments are the chain (`core`, `bchn`), the kind of case (`mempool`,
`intx`, `block`, `limits`, `tokens` (`bchn` only), `all`), the number of
cases of each kind, the seed (1 by default) and the number of the first case (0 by default). The script builds
with `haskell-dev build` and runs the spec binary with `--match` on the
right group and the settings in the environment, which can also be set by
hand:

| Variable              | Meaning                                   | Default        |
|-----------------------|-------------------------------------------|----------------|
| `HASKOIN_FUZZ_CASES`  | cases of each kind                        | 1000           |
| `HASKOIN_FUZZ_SEED`   | the seed of the run                       | 1              |
| `HASKOIN_FUZZ_FROM`   | the number of the first case              | 0              |
| `HASKOIN_FUZZ_BATCH`  | cases funded and sent to the node at once | 250            |
| `HASKOIN_FUZZ_SHRINK` | rounds of shrinking of a difference       | 40             |
| `HASKOIN_FUZZ_LOG`    | a file for the log (the script: the screen) | none: silent |

The log says the seed, the progress after each batch, and for each
difference the case number, the case as data, the answers of both sides, the
hex the node got, and the same for the case once shrunk. At the end it counts
the answers the two gave alike, by reason, and the differences each rule of
exclusion set aside.

**Reproducing a difference.** Case `n` of seed `s` depends on nothing but
`n` and `s`: `scripts/fuzz.sh CHAIN KIND 1 s n` generates it again. The
chain it runs on is the same on every run as well (the clock of the node is
fixed with `setmocktime`, and every block after the first ones is built by
the harness), except for the coins funded by the cases run before it in the
same run, which change the height; the lock times and sequences of a case
are relative to the tip, so the case means the same at any height. The hex
in the log is the transaction or block as the node got it.

**The short run.** `Haskoin.Validation.BitcoinCore.FuzzSpec` and
`Haskoin.Validation.BitcoinCashNode.FuzzSpec` run 1,000 cases of each kind
from seed 1, each kind against a node of its own. A difference that no rule
below excludes fails the test, which names the case, shrunk. The seed is
fixed so that the suite runs the same cases every time.

## How it works

`Haskoin.Validation.Fuzz` (in `test/`) is the driver, and knows nothing of
Bitcoin: it makes case `n` of a run from the generator of QuickCheck with a
seed of its own, hands the cases to the target in batches, counts the
answers, and shrinks each difference with the shrinker of the target, a
batch of smaller cases at a time, keeping the first that still differs. It
does not use the runner of QuickCheck because a case is cheap only in a
batch: one request of JSON-RPC holds the calls of a whole batch
(`rpcBatch` of `test/BitcoinCore.hs` and `test/BitcoinCashNode.hs`).

`Haskoin.Validation.BitcoinCore.Fuzz` and
`Haskoin.Validation.BitcoinCashNode.Fuzz` are the harnesses. Each starts a
regtest node, fixes its clock, mines the first blocks to a script anyone can
spend (P2SH of `OP_TRUE`) and reads them. Then, for each batch:

1. **The cases are data.** A case says which coins it needs (a value and a
   lock, and on Bitcoin Cash its tokens), and for each input which coin it
   spends, its sequence, and the changes to make to its stack once signed;
   its outputs, lock time, fee, and changes to make after signing; for a
   block, its transactions, coinbase and the changes of the block.
2. **The coins are funded in a block of the harness.** The coins of the
   batch are paid by one transaction for each transaction of a case, from
   one transaction that splits coins of the harness, in a block mined and
   sent with `submitblock` (the outputs need not be standard). On Bitcoin
   Cash, a transaction whose coins hold tokens gets them from a genesis of
   its own, so that the category is fresh.
3. **Each case becomes a transaction** against the chain as it then stands:
   lock times and sequences resolve against the tip and the age of each
   coin, outputs share what is left after the fee, signatures are made over
   the digests of the library (a wrong digest would show as a refusal by the
   node), and the changes are applied.
4. **Both sides answer.** Nothing a case does stays in the node: the mempool
   test and the proposals change nothing, so every case of a batch meets the
   same chain, and the mempool stays empty.

### The three kinds of case

| Kind      | The node                               | The library                         |
|-----------|----------------------------------------|-------------------------------------|
| `mempool` | `testmempoolaccept`                    | `acceptTransaction`, `acceptToMemoryPool` |
| `intx`    | the transaction alone in a block over the tip, in `getblocktemplate` proposal mode | `validateBlock` |
| `block`   | a block of 0 to 8 transactions, in proposal mode | `validateBlock`             |

The proposal mode runs every rule of a block but the proof of work. The
coinbase of a block claims the subsidy and the fees, and on Bitcoin carries
the witness commitment when a transaction has a witness.

### What is compared

The verdict, and the reason in full: the reject string, and

- on Bitcoin, for a script that fails in the mempool, the input that the
  node names in its details (`input N of ...`), against the index of the
  error of the library;
- on Bitcoin Cash, for the mempool, the class of the refusal that the node
  writes before the reason (`16: `, `64: `, `66: `), against `rejectCode`.

A block that fails a script on Bitcoin Cash gives only `blk-bad-inputs`:
the error of the interpreter is compared in the mempool only.

### What it generates

The generators know the grammar of what they make, so that most cases are
near the edge between valid and invalid, where the order of the checks
decides the reason. Over half of the transactions are clean (standard
outputs, a lock time and sequences that pass, a fee that pays) and break
only in their scripts or their stacks; the others break the rules of the
transaction as well.

- **Transactions.** One to five inputs (30 at times), up to 30 outputs,
  versions 1, 2, 3 (TRUC on Bitcoin) and others up to 2^32 - 1; lock times
  of the next block, the one after, and around 500,000,000; sequences final,
  of the relative lock of the age of the coin and one less and one more, in
  blocks and in time, with the flag that disables them; fees at a rate
  around the minimum of relay, absolute, zero and negative; inputs that
  spend a coin twice, the null output, a coin that does not exist, coinbases
  around their maturity; transactions of 64 and 65 bytes without witness;
  outputs at the limits of data carriers and of standard sizes.
- **Amounts.** Shares of the coins, the dust threshold of each output and
  one more or less, zero, `MAX_MONEY` and one more, 2^63 and 2^64 - 1.
- **Coins of every standard kind**, each signed right: P2PK, P2PKH (also
  with uncompressed keys), bare multisig, P2SH, and on Bitcoin P2WPKH,
  P2WSH, both nested in P2SH, Taproot by the key and by a script (leaf
  versions, sibling leaves, annexes), pay to anchor, witness programs of the
  versions to come; on Bitcoin Cash P2SH of 20 and of 32 bytes, Schnorr and
  ECDSA signatures, hash types with and without `SIGHASH_FORKID` and
  `SIGHASH_UTXOS`.
- **Changes to an unlocking stack** after signing: a bit of an item flipped,
  the hash type replaced, two items swapped, one dropped, inserted or cut, a
  push written larger than needed, a signature made high S, the stack moved
  between the input script and the witness, an opcode added to the input
  script.
- **Scripts**, built from snippets with a known stack shape, joined with
  `OP_VERIFY`, with the stack that satisfies them: signature checks (also by
  the wrong key or empty), multisig (both modes on Bitcoin Cash, the field
  of bits included), `OP_CHECKSIGADD`, `OP_CHECKDATASIG`, hash locks of every
  hash, `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` around the lock
  time and the sequence of the transaction, arithmetic at the edges of
  numbers (and on Bitcoin Cash numbers up to 10,000 bytes, with
  multiplication, division and remainder), branches with selectors that are
  and are not minimal, opcodes that move items, the opcodes of bytes of
  Bitcoin Cash, the opcodes that read the transaction with indices out of
  range, loops and functions of May 2026 near their limits, opcodes that are
  disabled, reserved, unknown or `OP_SUCCESS`, inside branches that run and
  that do not, and the limits of a script (items of 520 and 10,000 bytes,
  201 opcodes, 1,000 items, the depth of branches, the budget of operations
  and of hashing, the budget of signature checks of tapscript). A quarter of
  the scripts are then changed by their grammar: an opcode added, dropped or
  replaced, an item of the stack added, dropped or moved, a number written
  with a byte too many, a script that ends in the middle of a push.
- **Tokens** (Bitcoin Cash): coins with fungible tokens (up to 2^63 - 1)
  and non-fungible ones of each capability, with commitments around 40 and
  128 bytes; outputs that move all of them, one more, one less, that mint
  from a genesis, or claim a category of nothing; prefixes of tokens that
  cannot be read.
- **Blocks.** Spends of outputs of the same block; the coinbase with its
  height wrong, missing or pushed in a larger form, claiming one satoshi
  more or less, with an input script of 2 to 100 bytes and around; the
  witness commitment missing, wrong, twice, or with a nonce of 31 bytes; a
  wrong Merkle root, the last transaction repeated (the mutation of
  CVE-2012-2459), a transaction twice, two swapped, the order of the case
  instead of the canonical order of Bitcoin Cash, no coinbase or two;
  outputs with 1,000 `OP_CHECKMULTISIG` around the limit of signature
  operations of a block.

### The model of the node

Some differences come from the harness, not from the library. These are
avoided by building the cases so that they cannot happen, and each choice
is a rule of the harness:

- **No mempool.** Every case meets an empty mempool, so the rules that need
  one (fee rates against the pool, conflicts, packages, chains of
  unconfirmed transactions) never apply, as the library leaves them to its
  caller.
- **No fee cap of the RPC.** `testmempoolaccept` refuses a transaction of a
  fee rate over 0.1 BTC/kvB on Bitcoin (`max-fee-exceeded`), and Bitcoin
  Cash Node one of an absurd fee; these are limits of the RPC, not of the
  mempool, and the harness turns them off (`maxfeerate` 0,
  `allowhighfees`).
- **The coins the node does not store.** A coin whose locking script begins
  with `OP_RETURN` or is over 10,000 bytes is never added to the coin set of
  a node. The harness funds such coins, and leaves them out of the coins it
  gives the library.
- **Several threads for the scripts of a block** (`-par=4`), as a node with
  several cores runs by default: the scripts of a block are checked after
  every other rule of the block, which is the order of the library.
- **Bytes the node can read.** A witness whose every stack is empty is
  written as no witness, and no transaction of Bitcoin has zero inputs: the
  node refuses to read either over RPC (`TX decode failed`), and the bytes
  would not be those of the case.
- **The height of the chain on Bitcoin Cash.** The regtest of Bitcoin Cash
  Node enforces BIP 65, BIP 66 and BIP 68 only from heights 1351, 1251 and
  576, and BIP 34 never. The library follows those heights (`lateRules` of
  `bchRegTest`, tested by `RegtestHeightsSpec`); the harness starts from
  height 1,400 by default, so that its cases test the rules of today's
  chain, and `HASKOIN_FUZZ_START` (250 or more) starts it lower, to fuzz the
  chain below 576, 1251 or 1351 against the node. A block
  of cases is checked by the library against the unspent coinbases of the
  chain too: the node checks BIP 30 on every block of that regtest, and a
  coinbase that repeats one of the chain is refused (`bad-txns-BIP30`).

### The rules that exclude a difference

A difference is excluded only by one of these rules, and the report counts
each rule apart. Nothing else is set aside.

1. **Parallel script checks** (Bitcoin, blocks). A node that checks the
   scripts of a block on several threads reports the failure that its
   threads find first in time; the library reports the first in the order
   of the block. When both answer `block-script-verify-flag-failed (...)`
   and the error of the node is that of an input that fails in the library
   too (every input is checked alone with `scriptChecks`), the difference is
   excluded.

No rule excludes a difference on Bitcoin Cash. (BIP 34 on its regtest was
excluded until the library took the heights of regtest from `lateRules`.)

## What it found

Runs of the fuzzer against Bitcoin Cash Node 29.2.0 found two differences
of the library, each now fixed with its case as a test:

- **The order of `CheckRegularTransaction`.** Under 120 inputs the node
  walks the inputs once, and refuses input `i` if it spends the null output,
  then if a later input spends the same output: a pair of duplicates before
  a null input is `bad-txns-inputs-duplicate`. The library checked every
  input for the null output first, and answered `bad-txns-prevout-null`
  (`TransactionSpec`).
- **The class of a lock time not passed in the mempool.** The node reports
  the failures of `ContextualCheckTransaction` for the next block
  (`bad-txns-nonfinal`, `bad-txns-undersize`, `bad-txns-version`) as
  nonstandard (`64:`) with no penalty for the peer. The library gave them
  as invalid (`16:`); `acceptToMemoryPool` now gives `TxRelayNonFinal`,
  `TxRelayUndersize` and `TxRelayVersion` (`PolicySpec`). The audit of the
  port by reading found the same, with the same fix.

## What it does not reach

- Rules that need a mempool, a peer or a header: they are outside the
  library or checked elsewhere (`connectBlocks` checks the headers).
- Blocks near the size and weight limits outside the kind `limits` (see
  [Blocks at the limits](#blocks-at-the-limits-and-tokens)).
- The error of a script in a block of Bitcoin Cash: the node gives only
  `blk-bad-inputs`.
- BIP 30 of a repeated coinbase on Bitcoin (BIP 34 makes it impossible:
  regtest of Bitcoin Core asks for the height from block 1; the kind
  `limits` repeats other transactions instead), and fee sums out of range
  in a block (the coins of a case cannot hold that much).
- `bad-txns-token-dupe-genesis` and an overflow of the fungible amounts of
  the inputs: the category of a token is the id of a transaction whose
  output 0 is spent, and the amounts of one category never add up past
  2^63 - 1, so no coin can be funded for either.
- Rules that apply below the anchor or before an upgrade: the chains of the
  harness are regtest chains where every rule of today applies.

## Blocks at the limits and tokens

Three kinds of case reach rules that the kinds above leave out
(`scripts/fuzz.sh CHAIN limits N` and `scripts/fuzz.sh bchn tokens N`):

- `limits` on Bitcoin: the weight 4,000,000 and the size without witness
  1,000,000 (each -2 to 2), the signature operation cost 80,000 (-4 to 4),
  BIP 30, transactions of no input;
- `limits` on Bitcoin Cash: the size 32,000,000 (the limit of regtest), the
  signature checks of a block (226,950) and of a transaction (3,000), each
  -2 to 2;
- `tokens` on Bitcoin Cash: transactions of CashTokens, in a block and
  through the mempool.

**Reaching a limit exactly.** A block of `limits` holds a padding
transaction that needs no signature; once the block is built, the harness
measures it with the library (`blockWeight`, `blockStrippedSize`,
`transactionSigOpCost`, `blockSize`) and rewrites the padding: an output of
`OP_RETURN` and zeros fills the size four units of weight a byte, the item
that a P2WSH `OP_DROP OP_TRUE` drops fills the witness one unit a byte, an
output of bare `OP_CHECKMULTISIG` and `OP_CHECKSIG` adds 80 and 4 of
signature operation cost, and P2WSH inputs with `OP_CHECKSIG` in a branch
that does not run add 1. On Bitcoin Cash 33 padding transactions share the
32 MB, each under the 1,000,000 bytes of a transaction. The signature
checks are counted, not measured: the block holds only inputs whose
redeem script checks one signature by `OP_CHECKMULTISIGVERIFY` against 20
copies of one key (20 checks, `nKeysCount`, for one verification) and by
`OP_CHECKSIGVERIFY`, with an item of padding that brings the input script
near 10,000 bytes for the budget of operation cost; 280 checks an input,
ten inputs a transaction.

**BIP 30 on Bitcoin.** Regtest of Bitcoin Core pins no block of BIP 34
(`BIP34Hash` is zero), so the node checks BIP 30 on every block. Its
coinbases hold their height from block 1, so a coinbase cannot repeat
another; the cases repeat at the end of the block a funding transaction of
the batch (its outputs unspent: `bad-txns-BIP30`), the last split (its
change unspent), or the split of the batch before (every output spent: the
check passes and the inputs are missing). The library is given the
unspent outputs of those transactions as the node holds them.

**A transaction of no input on Bitcoin.** The RPC cannot decode one alone,
but `submitblock` and the proposals read a block that holds one: the zero
after its version is the marker of BIP 144, so with no output it is read
as itself (`bad-txns-vin-empty`), and with outputs it is read otherwise or
not at all (`Block decode failed`). The library now answers every block
case from the bytes the node got (`deserialize` of `Block`), not from the
block the harness built.

**Tokens.** Coins of one category, spent all or but the coin at output 0
of their funding transaction, and at times a mature coinbase; outputs of
the category of the coins, of a genesis from the transaction of the coin
of any input (index 0 or not), of no category; fungible amounts summing to
2^63 - 1 and one more in a genesis, or past the inputs; NFTs of each
capability with commitments of 0 to 200 bytes around 40 and 128.

**What they found.** No difference: Bitcoin `limits` 10,000 cases (seed
7001), Bitcoin Cash `tokens` 300,000 in a block and 300,000 through the
mempool (seed 7002), Bitcoin Cash `limits` 500 (seed 7003). The short run
of the suite has 40 cases of `limits` on Bitcoin (15 s), 10 on Bitcoin Cash
(about a minute) and 300 of each kind of `tokens`.
