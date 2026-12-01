# Audit of the rules of Bitcoin against Bitcoin Core 32.1

The rules of Bitcoin in this library are a port of Bitcoin Core 32.1. They
pass the test vectors of the node, and the differential tests of
[README.md](README.md). This page is the record of an audit that looked for
what those leave out: a transaction or a block that the node and the
library judge differently, or refuse for different reasons.

It says what was compared, how, what was found, and what was not covered.
The tests it left behind are in `AuditSpec` and `AuditScriptSpec`, under
`test/Haskoin/Validation/BitcoinCore/`.

## The result

No transaction and no block was found that the node and the library judge
differently, and none that they refuse with different reject strings.

One defect of cost was found and fixed, in the script interpreter: see
[The cost of the alternate stack](#the-cost-of-the-alternate-stack).

Some answers of the node are not reproduced, on purpose or because they
depend on what only a node has: see [Where the library differs on
purpose](#where-the-library-differs-on-purpose).

## What was compared

The C++ of the node was read beside the Haskell, function by function, and
every check that the C++ makes was written in a ledger with the Haskell
that makes it. The ledger has 330 checks. The files, and where their port
is:

| Bitcoin Core 32.1                                   | Checks | The library                               |
|-----------------------------------------------------|--------|-------------------------------------------|
| `interpreter.cpp`: `EvalScript`, `EvalChecksig`     | 96     | `Interpreter.Eval`                        |
| the encodings of signatures and keys                | 21     | `Interpreter.Signature`                   |
| `FindAndDelete`, `script.cpp`                       | 17     | `Interpreter.Script`, `Transaction`       |
| `CScriptNum`, `CastToBool`                          | 7      | `Interpreter.Number`                      |
| `SignatureHash`, `SignatureHashSchnorr`             | 21     | `Interpreter.SigHash`, `Taproot`          |
| the signature checker, `pubkey.cpp`                 | 18     | `Interpreter.Verify`, `.Signature`        |
| `VerifyScript`, `VerifyWitnessProgram`              | 34     | `Interpreter.Verify`                      |
| `tx_check.cpp`, `tx_verify.cpp`                     | 29     | `Transaction`                             |
| `validation.cpp`: the checks before the mempool     | 19     | `Policy`, `Transaction`                   |
| `policy.cpp`, `solver.cpp`, `feerate.cpp`           | 28     | `Policy`                                  |
| `validation.cpp`: a block, and `merkle.cpp`         | 29     | `Block`, `Haskoin.Validation.Merkle`      |
| `primitives/transaction.h`, `serialize.h`           | 11     | `Haskoin.Transaction.Common`, and below   |

The module names are under `Haskoin.Validation.BitcoinCore` unless they
start with `Haskoin`; `Taproot` is `Haskoin.Transaction.Taproot`, and the
sizes that the node reads are in `Haskoin.Network.Common`.

Of the 330 checks, 323 are the same check in the same place of the order,
so that the first error is the node's. The others:

- Two are places where the node stops with an assertion and the library
  returns an error: a script run under the signature version of the Taproot
  key path, which runs no script, and sets of script flags that the node
  never uses (`CLEANSTACK` without both `P2SH` and `WITNESS`, `WITNESS`
  without `P2SH`). Nothing that validation does reaches them.
- Four are rules of the mempool, which the library leaves to its caller as
  the README says: a transaction already in the mempool or in conflict
  with one, `txn-already-known`, the fee rate of a full mempool, and the
  limits on the families of TRUC transactions.
- One is the proof of work of the header, which `Haskoin.Block.Headers`
  checks and this audit did not cover.

Reading turned up nothing else. Particular attention went to the widths
of integers (a script number of four or five bytes in a 64-bit integer,
the comparisons of lock times and sequences, the unsigned version of a
transaction, the counts of `OP_CHECKMULTISIG`), to the order of the
checks, and to where the iterator of the node stands after a push that a
script cuts short, which decides what `FindAndDelete` keeps and what the
legacy digest hashes.

## How it was settled against the node

Reading shows that two programs look alike. Only running them shows that
they answer alike. So every area was also run against a regtest node of
Bitcoin Core 32.1 in Podman, which is the oracle: the reject string of the
library for the mempool is compared with `testmempoolaccept`, and for a
block with `getblocktemplate` in proposal mode, which runs every rule of a
block but the proof of work.

### Random scripts

`AuditScriptSpec` makes scripts at random and locks each in an output of
one of eleven kinds: a witness script of version 0 (bare and nested in
P2SH), P2WPKH (bare and nested), a redeem script of P2SH, an output script
that no relay rule knows, an input script that checks a signature of
itself, a tapscript in a tree of any depth up to 128 and one beyond, the
key path of Taproot, and a witness program of any version and size (bare
and nested). The transaction that spends it has one to three inputs and
outputs, lock times and sequences around the height of the chain, and an
input script or a witness with one thing wrong some of the time.

The scripts are random strings of opcodes and pushes, and templates around
what test vectors reach least:

- signatures of every hash type, the undefined ones too, over every script
  code that `OP_CODESEPARATOR` can make, in branches taken and not taken;
- signatures in strict DER whose numbers are half the order of the curve,
  where S turns high, and the order itself, from which the node reads both
  numbers as zero;
- the signature of the hash of one, which `SIGHASH_SINGLE` signs outside a
  witness for an input with no output at its index;
- input scripts that check a signature of themselves, which
  `FindAndDelete` takes out of what is signed, pushed in the form it finds
  and in the form it does not;
- `OP_CHECKMULTISIG` with its counts at the limits, signatures in the
  wrong order, a dummy that is not empty, and the opcodes before it up to
  the limit of 201;
- a tapscript that checks one signature many times around its budget,
  `OP_CHECKSIGADD`, and `OP_SUCCESS` before and after a push cut short;
- numbers at the limits of four and five bytes, in their shortest form and
  not, read by every arithmetic opcode, by `OP_PICK` and `OP_ROLL` and by
  the lock time opcodes;
- the limits: a thousand items on the stacks, 520 bytes an item, 201
  opcodes, ten thousand bytes a script, each at, below and above.

Most random scripts fail at once with the same few errors. So many more
are made than are sent to the node: the library judges each, and a few go
to the node of each kind of output, of each template with each fault put
in its signatures, and of each pair of verdicts (mempool and block). That
makes the rare verdicts as present as the common ones. The choice cannot
hide a divergence, since a case goes to the node whatever the library says
of it.

The audit made 320,000 candidates in eleven runs, and sent 44,633 of them to
the node. The node and the library gave the same two reject strings for
every one. Every message of a script error that the library has, but that
of the unknown error, appeared in a compared verdict.

The spec runs 2,000 candidates from a fixed seed with the other tests.
`HASKOIN_AUDIT_FUZZ=candidates,seed,cases` runs others (the last number is
how many cases of a kind, a template and a pair of verdicts go to the
node), and `HASKOIN_AUDIT_LOG` names a file for every verdict compared.

### Cases made by hand

`AuditSpec` has the cases that need a precise transaction or block, each
with the verdict that the node gave:

- **Dust**, at the threshold and one satoshi below, for eleven kinds of
  output.
- **The form of an output script**, for 32 scripts at the edge of the
  standard forms (a hybrid key, a key pushed with `OP_PUSHDATA1`, counts
  written as pushes, witness programs of every odd size).
- **Limits of a transaction**, each at and above it: the size, the weight,
  the version, the size of a version 3 transaction, the input script, the
  signature operations of a redeem script and of a transaction, the 2,500
  of BIP 54, the witness of a standard spend.
- **Fees**: the fee rate rounded up, and the size that signature
  operations give a transaction. The size and the fee that the node
  reports for what it takes are compared too.
- **Lock times**: the lock time against the height and the median time
  past at the boundary, relative locks in blocks at the boundary and in
  seconds at the second (the test sets the clock of the node), the
  maturity of a coinbase, and the coins of a transaction in the mempool.
- **A block**: the input script and the claim of the coinbase, the height
  at its start where its form changes (16, 17 and 128), the witness
  commitment in every form that the search for it can meet (two of them,
  one cut short, one in another transaction, a reserved value of a wrong
  size), a weight of 4,000,000 and of 4,000,004, a size of 1,000,000 and
  of 1,000,001, 20,000 and 20,001 signature operations, two transactions
  repeated so that the Merkle tree pairs them one level up, coins made and
  spent in the block with relative locks.

### Bytes

The node reads a transaction inside a block more strictly than its RPC
reads one alone. So bytes were put where a transaction should be, in a
block whose header and witness commitment are those of what the library
read: a node that reads another transaction refuses the roots. Fifteen
forms were made by hand (the marker and the flag in every combination,
counts that are not canonical, counts above the limit of a size), and 400
came from four transactions with one or two bytes changed, dropped or
added. The node and the library failed together or gave the same verdict
on every one, and on eight forms of the bytes of a block (a count of
transactions that is not canonical or not that of the block, bytes after
the block, a header cut short).

### Signature operations

The node does not say how many signature operations it counts, only
whether a block has too many. So a block is filled with random scripts in
every place that counts (output scripts, input scripts, redeem scripts,
witness scripts, bare and behind P2SH), and one more script brings the
count of the library to the limit exactly. The node must take the count,
and refuse the same block with one operation more. Six blocks of 200
scripts each agree.

### The form of an output script

`decodescript` names the form that the node sees in a script. It agrees
with the library on 600 scripts: the standard forms, the same with one or
two bytes changed, multisig scripts with every way to write a count and a
key, and random bytes.

### Models

Where the node exposes nothing, two ways to the same answer are compared
without it, on thousands of random inputs: script numbers against a model
on unbounded integers over the whole range of 64 bits; the reader of
opcodes, `FindAndDelete` and the counters of signature operations against
models written from the C++ on plain lists of bytes; the lax DER parser
against libsecp256k1.

### The vectors of the node

The 2,244 cases of `script_assets_test.json` of the `qa-assets` repository,
which the package does not ship, were run with every set of consensus
flags: all pass.

## Do the tests see a defect?

A test that cannot fail proves nothing. So the library was broken on
purpose, 47 times, and the tests run:

- 26 changes of the rules of transactions and blocks, the policy, the
  reader of bytes and the script numbers: a limit moved by one, `<` for
  `<=`, the first commitment for the last, a rounding down for a rounding
  up, a check dropped. Each made a case of `AuditSpec` fail.
- 21 changes of the interpreter and of the digests: the hash of one for
  the wrong index, the budget of a tapscript off by one, `OP_16` counted
  as an opcode, a separator that the legacy digest keeps, the annex bit of
  the Taproot digest, and others of that size. The random scripts found 16
  of them as they were. The other five went unseen, which showed where
  the scripts were too random: signatures were rarely right after an
  `OP_CODESEPARATOR`, a budget rarely landed on its limit, and a rare
  fault was crowded out by common ones with the same verdict. The
  generators were changed for each, and the five were then found.

## What was found

### The cost of the alternate stack

After every opcode the node checks that the two stacks hold at most a
thousand items. The library counted the alternate stack for this each
time, which takes as many steps as it has items. A script that is not a
tapscript has at most ten thousand opcodes, and this cost nothing to speak
of. A tapscript has no limit but the weight of its block: one of a million
opcodes with 999 items on the alternate stack took 2.9 seconds on the
development build, and a block can hold four times that.

The machine now keeps the size of the alternate stack beside it
(`Interpreter.Eval`). The same script takes 0.65 seconds. The verdicts do
not change, and five tests of the limit on both stacks together keep the
count honest.

## Where the library differs on purpose

- **The order of two failures in one block.** A node with script threads
  runs the scripts of a block while it checks the rest, and reports a
  script that fails only if nothing else fails. A node with no thread
  (`-par=1`) reports a bad script before a fault of a later transaction.
  The library answers as the node with threads. The verdict is the same.
- **`txn-already-known`.** The node gives it for a transaction with a
  missing input when its cache holds a coin of that same transaction. The
  answer depends on what the cache of the node holds at the time. The
  library answers `bad-txns-inputs-missingorspent`.
- **The mempool.** What needs one is left to the caller, as the README
  says.
- **Where the node aborts**, as said above.

## What was not covered

- **The rules of headers**: proof of work, difficulty, time and version
  are `Haskoin.Block.Headers`, another module with its own tests.
- **BIP 30.** No test can make a block that repeats a transaction of the
  chain under the other rules of today: the check was read, not run
  against the node.
- **`IsBlockMutated`** and the classes of a failure
  (`TxValidationResult`, `BlockValidationResult`): the node uses them for
  its peers and shows them through no RPC. They were read only.
- **Three refusals that nothing reaches**: `datacarrier` (with the default
  limit a transaction is too heavy first),
  `bad-txns-accumulated-fee-outofrange` and `bad-txns-fee-outofrange` (the
  node itself says that the last cannot happen).
- **Sets of script flags other than the two in use.** The test vectors of
  the node run the interpreter with others; the node itself only shows
  the flags of relay and those of a block.
- **Below the anchor and hybrid validation**, which are rules of this
  library and not of the node.
- **Time.** Nothing was timed against the node. The cost above was found
  by reading.
