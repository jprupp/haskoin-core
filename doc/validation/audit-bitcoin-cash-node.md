# Audit of the port of Bitcoin Cash Node 29.2.0

This page records an audit of the Bitcoin Cash side of validation: the
script interpreter with the rules of May 2026, the rules of a transaction,
of relay and of a block, the tokens, and the adaptive block size limit. The
code already passed the test vectors of the node. The audit looked for what
the vectors do not reach, by two means: reading the C++ beside the Haskell,
check by check, and asking a real node for its verdict on 1,541
transactions and blocks built at the edges of the rules.

It says what was compared and how, what was found and fixed, and what was
not covered.

## What was compared

**By reading.** Each function of the node was read beside the function that
ports it, and every check it makes was written down with the Haskell that
makes it: 295 checks in all. The files of the node: `script/interpreter.cpp`
whole (the machine, the signature digest, the signature checker,
`VerifyScript`), `script.cpp` and `script.h` (the reader of scripts, the
numbers, `FastBigNum`), `bigint.cpp`, `script_num_encoding.cpp`,
`vm_limits.h`, `script_metrics.h`, `sigencoding.cpp`, `bitfield.cpp`,
`util/bitmanip.cpp`, `pubkey.cpp` (the lax DER reader, the two
verifications), `consensus/tokens.cpp`, `primitives/token.h` and
`token.cpp`, `consensus/tx_check.cpp`, `consensus/tx_verify.cpp`,
`consensus/abla.cpp`, `consensus/activation.cpp`, `policy/policy.cpp`,
`script/standard.cpp`, `feerate.cpp`, `coins.cpp` (`AddCoins`), and of
`validation.cpp` the functions `AcceptToMemoryPoolWorker`, `CheckInputs`,
`CScriptCheck`, `CheckBlock`, `CheckBlockSize`, `ContextualCheckBlock`,
`ConnectBlock`, the script flags and the limit of the next block.

**Against the node.** `AuditNodeSpec` starts Bitcoin Cash Node 29.2.0 on
regtest in a container, mines 1,401 blocks, funds every case in block 1,402,
and asks the node for its verdict on each case: `testmempoolaccept` for the
mempool, with the relay rules of the main network, and `getblocktemplate` in
proposal mode for a block. The answers are kept in
`data/bchn_audit_verdicts.json`. `AuditSpec` builds the same transactions
on a chain of its own and holds the library to the recorded answers, reject
string for reject string, so the cases run on every machine, with no node.

A reject string says little about a script that the node accepts. So the
cases use two devices that make the node check the library's arithmetic,
not only its verdict:

- **A script case pins its result.** The test runs a script with the
  library, and has the input script push every item that the library left
  on the stack. The locking script runs the script again and compares each
  item with the one pushed. The node accepts the spend only if its own
  interpreter leaves the same stack. When the library fails, the node must
  fail with the same error.
- **A cost case sits on the budget.** To a script it adds, in the script
  itself, the padding that brings the cost the library counts to the limit
  of the input exactly, which the node must accept, then one unit more,
  which the node must refuse. Sixty-two kinds of script, each for the
  cost rules of relay and for those of a block: if the library counted one unit
  wrong for any opcode, one of the two would differ.

The file also keeps, for each case, a digest of the input scripts that the
library made. The spec without the node compares it too, so a later change
to the library that moves a result or a cost fails there, and does not pass
by agreeing with itself.

The cases, by kind:

| Cases | What they cover                                                             |
|-------|-----------------------------------------------------------------------------|
| 201   | numbers: the largest and smallest of 10,000 bytes in every arithmetic opcode, division and modulo with every sign, numbers around 2^63 where the node changes representation, encodings that are not minimal, `OP_NUM2BIN`, `OP_BIN2NUM`, `OP_PICK`, `OP_SPLIT`, lock times |
| 553   | shifts: the four shift opcodes of 2026 by counts of 0, 1, 7, 8, 62 to 65, 2^31 - 1, 2^31, 2^63, more than 2^64, and negative ones, on numbers of both signs and on bytes of several lengths |
| 81    | control: conditions, loops and functions nested and crossed, what a branch not taken still checks, the depth of 100 across calls, recursion, identifiers, 1,000 items and functions |
| 131   | introspection: every opcode at the index -1, 0, each input and output, and one past the last, with tokens of every kind |
| 158   | signatures: 20 hash types by ECDSA and by Schnorr on three shapes of transaction (`SIGHASH_UTXOS` with every other flag, a coin with tokens), code separators, functions, key forms, `OP_CHECKDATASIG`, valid ECDSA signatures whose DER form is 64 bytes, and the cost of a signature of the transaction, to the unit |
| 34    | `OP_CHECKMULTISIG` in both modes: the field of bits (size, unused bits, count), signatures of the two kinds mixed, null signatures, 0 of 3, 0 of 0, 20 and 21 keys |
| 16    | pay to script hash of 20 and of 32 bytes, the segwit recovery exemption |
| 240   | the cost of each kind of opcode, to the unit, in relay and in a block |
| 61    | transactions: versions, lock times, relative locks, sizes of 61, 64 and 65 bytes, amounts, fees, data outputs of 223 and 224 bytes, output scripts of 201 and 202 bytes, bare multisig, dust |
| 52    | tokens: a new category of the largest amount, amounts in and out, tokens of each capability moved, changed and copied, commitments of 128 and 129 bytes, prefixes that do not parse, dust of an output with tokens |
| 14    | blocks: the canonical order, duplicates, coins made and spent in one block, the coinbase amount before the scripts, 3,000 and 3,001 signature checks in one transaction |

**By properties**, where two paths can be set against each other with no
node: the numbers of scripts against `Integer` over the whole range (written
and read back, padded, and through twelve arithmetic opcodes of the
interpreter against a model that uses only `Integer`); the reader of scripts
on random bytes against a reader written from the format alone; the cost of
a script, which is at least 100 for each instruction, never less than that
of any of its starts, and the same under a larger budget; and the tokens,
whose verdict does not depend on the order of the inputs or of the outputs
and never lets more out than came in.

## What was found

Three differences. Two are fixed. All else agreed: but for the ten cases of
the three findings, every case above gave, in the library, the verdict and
the reject string of the node the first time it ran.

### 1. Bytes that read as a transaction with a witness (fixed)

Bitcoin Cash has one transaction format. Bitcoin has two: in the second, a
zero byte stands where the count of inputs would be, then a one, and a
witness follows the outputs. To a node of Bitcoin Cash such bytes are a
transaction with no input, which it refuses. The library reads transactions
with the reader of Bitcoin on every network, so it read the same bytes as a
transaction with inputs and a witness, and its rules for Bitcoin Cash then
judged that transaction as if the witness were not there.

- Input: the bytes of the case "the bytes of a transaction with a
  witness". Read the way of Bitcoin, they spend a real coin that anyone can
  spend. They are built so that the way of Bitcoin Cash reads them too, to
  the last byte: no input, and one output whose script is the rest.
- The node: `16: bad-txns-vin-empty` in the mempool, and the same in a
  block.
- The library, before: accepted, in the mempool and in a block.
- The fix (`Haskoin.Validation.BitcoinCashNode.Transaction`): the rules
  take a transaction that has a witness for what the node sees. Its id is
  the hash of all its bytes (`txId`), its size is that of all its bytes
  (`txSize`), it is no coinbase (`isCoinbase`), and it has no input
  (`checkTransactionCommon` gives `TxInputsEmpty`). A block that holds one
  now has the Merkle root that the node computes, so the two refuse it for
  the same reason. The reader itself, in `Haskoin.Transaction.Common`, is
  not changed: it serves both chains, and other packages read with it.

A miner could have used this to make a block that the library takes and the
network refuses. A caller that keeps its own index of transactions by id
should know that `txHash` of `Haskoin.Transaction.Common` still gives such a
transaction the id of Bitcoin; nothing valid on Bitcoin Cash has a witness.

### 2. The class of three refusals of the mempool (fixed)

A transaction whose lock time has not passed, or of less than 65 bytes, or
of a version other than 1 and 2, breaks a rule of blocks. In a block the
node says so, and punishes the peer. From the mempool it gives the same
string with the reject code of a transaction that is not standard, and does
not punish the peer: the transaction may be valid later.

- Input: the cases "a lock time of the height", "a lock time in seconds far
  ahead", "61 bytes", "64 bytes", and three more transactions under 65
  bytes.
- The node: `64: bad-txns-nonfinal`, `64: bad-txns-undersize`.
- The library, before: the right string, with the class of an invalid
  transaction (`16`) and a punishment of 10 or 100.
- The fix: `checkMempoolRules` gives `TxRelayNonFinal`, `TxRelayUndersize`
  and `TxRelayVersion`, three new errors with the strings of `TxNonFinal`,
  `TxUndersize` and `TxVersion`, the class `RejectNonstandard` and no
  punishment. A block still gives the old three.

### 3. Rules that regtest starts late (not fixed, on purpose)

The library applies the rules of today from the first block of a regtest
chain. The node does not: on regtest it enforces relative lock times in
blocks, `OP_CHECKSEQUENCEVERIFY` and the median time past for lock times
only from height 576, `OP_CHECKLOCKTIMEVERIFY` from height 1,351, and it
never asks for the height in the coinbase.

- Input: the cases "a relative lock of 2 blocks" and "a relative lock of
  512 seconds" in a block at height 103, where the cases first ran.
- The node: accepted. From height 576 it answers `bad-txns-nonfinal`, as
  the library does at every height.
- The library: `bad-txns-nonfinal`.

This is left as it is. The public networks are past all of these heights by
hundreds of thousands of blocks, below their anchors, so nothing differs
there. On regtest the library is the stricter of the two, and the node's
own mempool and miner follow the stricter rules from the start (relay
always enforces them, and the miner always writes the height), so a chain
that a regtest node builds by itself passes. Carrying the four heights of
regtest would add old rules to the block path for the sake of a test
network. A test that hands a regtest node blocks that break these rules
must start above height 1,351, as `AuditNodeSpec` does. The sentence of
[README.md](README.md) that says every rule of today applies from block 1
on both regtests is true of the library, and not of this node.

## What was not covered

Checked by reading and by the unit tests of the library only, because a
regtest node cannot be brought to the state, or not at a cost a test can
pay:

- A coin whose token prefix does not parse, and a coin with tokens from
  before tokens existed: on regtest tokens exist from the first block, and
  the node refuses the outputs that would make such coins.
- Token amounts of the inputs that overflow, and a new category equal to a
  spent one: no chain can hold such coins.
- The adaptive block size limit as it grows, a block at its size limit, the
  limit of signature checks of a block (its size limit over 141), fees of a
  block that leave the range of money, and a transaction of 1,000,000
  bytes: they need blocks of tens of megabytes. The limit has the test
  vectors of the node.
- The rules of the mempool that need a mempool: conflicts, transactions
  already known, the fee against a full pool.
- The script rules from before May 2025 and May 2026 (the count of 201
  operations, numbers of 8 bytes, the conditional depth of 100, opcodes not
  yet enabled). The library keeps them only as flags of the interpreter;
  the public chains are past them, and they have the vectors of
  `script_tests.json` and of the VMB packs.
- The signature digest without `SIGHASH_FORKID`, which no signature can use
  since strict encoding refuses it first. It has the vectors of
  `sighash.json`.
- Introspection of a value of exactly -2^63 satoshis, an error of the node
  that no coin can cause.
- The Schnorr verification, which the library builds from operations on
  points because libsecp256k1 has none for Bitcoin Cash, was checked
  against the node only through signatures that the tests make themselves,
  besides the vectors it already had. The parsing of public keys and ECDSA
  signatures is that of libsecp256k1 on both sides.
- Blocks below the anchor, which the library does not validate in full by
  design.

## Running it again

`haskell-dev test BitcoinCashNode.Audit` runs the cases against the recorded
verdicts, the properties, and, where Podman is there, the cases against the
node. After a case is added or changed, record the verdicts of the node
again, then read the difference of the file as a reviewer would:

```sh
HASKOIN_AUDIT_RECORD="$PWD/data/bchn_audit_verdicts.json" haskell-dev test AuditNode
git diff --stat data/bchn_audit_verdicts.json
```

A case whose verdict differs between the library and the node shows up in
`AuditSpec`, with both verdicts. That is a finding: settle it against the
C++ before anything else.
