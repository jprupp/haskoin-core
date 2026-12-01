# What Liquid Haskell proves about the validation code

This page says which facts about the validation code a machine has proved,
how to check them again, and, just as plainly, what has not been proved. It
is written for a reader who has never used Liquid Haskell.

## What Liquid Haskell is

[Liquid Haskell](https://ucsd-progsys.github.io/liquidhaskell/) is a checker
that runs inside the Haskell compiler, as a plugin. It reads extra types,
written in comments of the form `{-@ ... @-}`, that say more than Haskell
types can say: not only "an `Int`" but "an `Int` between 0 and the length of
this script". A type of that kind is a *refinement*. For each function that
has one, the plugin turns the code into logical formulas and asks an SMT
solver, z3, whether the code can ever break the refinement. If it can, the
build stops with the line and the case that fails. If it cannot, the module
is **SAFE**.

Three properties come with every function that has a refinement:

- **The refinement holds**: every value the function returns, in every case,
  satisfies its stated type, given that its arguments satisfy theirs.
- **Totality**: no pattern match can fail at run time.
- **Termination**: every recursive call is on a smaller argument, by a
  measure that the refinement names (for example "what is left of the
  script"), so the function cannot loop.

The comments change nothing in an ordinary build. Users and Stackage need
neither Liquid Haskell nor z3; the check is an extra, run by the maintainers.

## How to run it

```sh
scripts/liquid.sh        # needs z3 on the PATH
```

The script builds the library with the flag `liquid`, which turns the plugin
on for the modules that ask for it (an `OPTIONS_GHC -fplugin=LiquidHaskell`
pragma under `#ifdef LIQUID`). It recompiles every module on each run, so that
every checked module is checked again, and prints at the end:

```
Liquid Haskell: modules verified SAFE (8 of 8 that ask for it):
  Haskoin.Util.Liquid
  Haskoin.Validation.Amount
  Haskoin.Validation.BitcoinCashNode.Interpreter.Number
  Haskoin.Validation.BitcoinCashNode.Interpreter.Script
  Haskoin.Validation.BitcoinCashNode.Interpreter.Stack
  Haskoin.Validation.BitcoinCore.Interpreter.Number
  Haskoin.Validation.BitcoinCore.Interpreter.Script
  Haskoin.Validation.Merkle
Time: 66 s; peak memory of one process: 1008 MB
```

It exits with a non-zero status if any module that asks for the check is not
SAFE, or if the build fails. A whole run takes about a minute once Liquid
Haskell itself is built (five minutes the first time, from the Stackage
snapshot). The plugin can use a great deal of memory on some modules, once
26 GB, so the script runs the build under a hard cap of 6 GB, with no swap,
one module at a time and a limit of ten minutes.

## What is proved

Each line gives the fact proved, the module (under `Haskoin.Validation`),
and what it means for Bitcoin.

- **`readOp` takes at least one byte of a script and never more than what is
  left; the data of a push fit in what it took**
  (`BitcoinCore.Interpreter.Script`). The reader of opcodes of the Bitcoin
  interpreter (`GetScriptOp`) never reads past the end of a script, whatever
  its bytes, and always moves forward.
- **`walkOps` terminates, whatever the step it runs**
  (`BitcoinCore.Interpreter.Script`). The main loop of the Bitcoin
  interpreter (`EvalScript`), which `evalScript` runs through `walkOps`,
  ends on every script.
- **`findAndDelete` and `isPushOnly` terminate and stay inside the script**
  (`BitcoinCore.Interpreter.Script`). `FindAndDelete` of the legacy
  signature digest and `IsPushOnly` end on any script.
- **`getScriptOp` leaves the reader strictly after where it started and not
  past the end; the data fit in between**
  (`BitcoinCashNode.Interpreter.Script`). The same for the reader of the
  Bitcoin Cash interpreter: no read outside the script, always forward.
- **`scriptOps` and `findAndDelete` terminate**
  (`BitcoinCashNode.Interpreter.Script`). The list of opcodes of a script
  (used by the signature digest and the policy) and `FindAndDelete` end. The
  run-time check that a step moves forward, which `findAndDelete` had, is
  now proved and was removed.
- **The depth of a stack is the number of its items, after every operation**
  (`BitcoinCashNode.Interpreter.Stack`). The count that the Bitcoin Cash
  interpreter keeps next to its stack and alternate stack, for the 1000-item
  limit, `OP_DEPTH`, `OP_PICK`, `OP_ROLL` and `OP_CHECKMULTISIG`, never
  drifts from the stack. The type is abstract, so this holds for every stack
  the interpreter can hold.
- **Pops on the Bitcoin Cash stacks return `Nothing` on a stack too shallow,
  and change the depth by exactly what they take**
  (`BitcoinCashNode.Interpreter.Stack`). No pop or pick can fail at run
  time; the interpreter turns `Nothing` into the error of the node.
- **`numToInt` returns a value in [-2^31, 2^31 - 1]**
  (`BitcoinCore.Interpreter.Number`). `CScriptNum::getint` clamps as the
  node does; the operands of `OP_PICK`, `OP_ROLL` and the multisig counts
  are in the range of `int32_t`.
- **`decodeNum` succeeds only on bytes no longer than its limit**
  (`BitcoinCore.Interpreter.Number`). No number longer than 4 bytes (5 for
  the lock-time opcodes) is ever read.
- **`clampInt32` and `toInt64Clamped` return values in the range of
  `int32_t` and `int64_t`** (`BitcoinCashNode.Interpreter.Number`).
  `getint32` and `getint64` of the node; the conversion from `Integer` never
  wraps around.
- **`decodeNumber` and `checkNumberEncoding` succeed only on bytes no longer
  than the size given** (`BitcoinCashNode.Interpreter.Number`). No script
  number longer than its limit (4, 5, 8 or 10,000 bytes) is read.
- **Each level of the merkle tree is not empty and at most half the level
  below, rounded up; the climb to the root ends** (`Merkle`).
  `ComputeMerkleRoot` of both nodes, used for the merkle root of every block
  and the witness root of Bitcoin, ends on every list of transactions, the
  empty list included (zero root).
- **`toMoney` returns a `Word64` equal to its argument and in [0,
  MAX_MONEY]** (`Amount`). The fee of a transaction (`checkTxInputs`) and
  the fees of a block (`connectBlock` on both chains) are converted to
  `Word64` only when in `MoneyRange`, so they never wrap around.

`Haskoin.Util.Liquid` holds a few small examples of the syntax, used by
nothing in the validation code.

### Every assumption

A proof is only as good as the facts it starts from. These are all of them:

- **The specifications that Liquid Haskell 0.9.12.2.1 ships** for `ByteString`
  (`length`, `drop`, `take`, `uncons`, `splitAt`, `null`, and the measure
  `bslen`), for lists (`length`, `take`, `drop`) and the fact that a `Word32`
  is not negative. These state the documented behaviour of the libraries;
  they are part of the tool.
- **No `assume`** in the code of the library: no function is taken on trust,
  and no module turns off termination or totality (`--no-termination`,
  `--no-totality`, `lazy` are not used).
- **One option**: `Haskoin.Validation.BitcoinCashNode.Interpreter.Number` is
  checked with `--prune-unsorted`, which makes the plugin ignore the
  specifications of library functions that it cannot read in the sort of
  `Word8` (the bit operations on the last byte of a number). Ignoring a fact
  can only make a proof harder, never easier; a deliberately wrong
  refinement of that module is still rejected (see below).

### How the proofs were tested

A proof that cannot fail proves nothing, so each key refinement was broken on
purpose, and the check had to reject it:

| Break | Result |
|-------|--------|
| `readOp` without the length check of a push | UNSAFE |
| `walkOps` moving back one byte on each opcode | UNSAFE (termination) |
| `findAndDelete` of Bitcoin without its guard against an empty string | UNSAFE (a copy of nothing would not move) |
| `computeMerkleRoot` without its case for no leaf | UNSAFE |
| the level up of the merkle tree dropping the lone last hash | UNSAFE |
| `numToInt` clamping at 2^31 instead of 2^31 - 1 | UNSAFE |
| `getScriptOp` of Bitcoin Cash not moving past a one-byte opcode | UNSAFE |
| `Stack.push` forgetting to count the item | UNSAFE |
| `Stack.dropN` with the old formula `max 0 (depth - n)`, wrong for a negative `n` | UNSAFE |
| `toMoney` without the upper bound | UNSAFE |
| `clampInt32` with a refinement one too tight | UNSAFE |
| `checkNumberEncoding` accepting one byte too many | UNSAFE |

## What is not proved, and why

**Agreement with the reference nodes.** Liquid Haskell proves that the code
keeps the invariants written in its refinements. It does not prove that the
code computes what Bitcoin Core or Bitcoin Cash Node compute. That is the job
of the test vectors of the nodes (`script_tests.json`, `tx_valid.json`, the
`script_assets_test.json` of Bitcoin Core, the VMB tests of Bitcoin Cash
Node, and the others listed under [Tests](README.md#tests)) and of the differential
tests against the nodes. A module that is SAFE can still disagree with the
node; a module that agrees with the node on every vector can still break an
invariant on an input no vector has.

**Fixed-width arithmetic.** In the logic of Liquid Haskell, `Int`, `Int64`,
`Word64` and the other fixed-width types are unbounded integers, and
`fromIntegral` is the identity. A computation that overflows or a conversion
that narrows is therefore accepted as if it were exact. No refinement here
claims the absence of an overflow unless it bounds the value itself, inside
the range of its type: `toMoney` (below 2^64 because below MAX_MONEY), the
clamps of the number modules. Where code computes with `Integer`, as the
amounts of transactions do, there is no overflow to prove.

- The arithmetic of script numbers on Bitcoin (`Int64`) is not proved free of
  overflow. The argument that it is, numbers of at most 5 bytes, sums below
  2^40, is in the header of `BitcoinCore.Interpreter.Number`; proving it
  needs the bounds of each byte and powers of 256, which Liquid Haskell 0.9.12
  handles poorly, and the arithmetic itself is in `Eval`, which it cannot
  read (next point).
- The adaptive block size limit (`BitcoinCashNode.Abla`) ports `uint64_t`
  arithmetic of the node, where a subtraction may wrap around by design. The
  model of Liquid Haskell has no wrap-around, so a proof of the bounds of its
  state would not be about the code that runs. Not attempted.
- The cost counters of the Bitcoin Cash VM (`Interpreter.Metrics`) are
  `Int64`. Their growth depends on arguments computed in `Eval`; a refinement
  of `Metrics` alone would only hold if `Eval` were checked too.

**Modules the plugin cannot read.** Liquid Haskell 0.9.12 crashes ("addC:
malformed constraint") on a module that reads, with `x.field`, a field name
that several records share, and runs out of memory on a large sum type with a
derived `Generic` instance. Most validation modules use record dot syntax
throughout and are not checked:

- the evaluators (`BitcoinCore.Interpreter.Eval`,
  `BitcoinCashNode.Interpreter.Eval`), with the conditional stacks, the
  1000-item limit, the 520-byte limit of an item, the op count, the
  multisig counts and the introspection indices. Their limits are checked at
  run time, where the node checks them, and tested at each limit; they are
  not proved. Pops on the Bitcoin stack (a `Seq`) are pattern matches whose
  failing case returns `ErrInvalidStackOperation`: GHC's check of incomplete
  patterns, not Liquid Haskell, rules out a failed pop there.
- the loop of the Bitcoin Cash evaluator ends because each step spends one
  unit of a fuel bounded by the op-cost budget (header of its module); the
  argument is simple, but not machine-checked.
- the other readers of opcodes of Bitcoin (`serializeScriptCode` in
  `SigHash`, the scan for `OP_SUCCESSx` in `Verify`, `matchMultisig` in
  `Policy`, the signature-operation counters and `lastPushData` in
  `Transaction`) move forward by what `readOp` took, which is proved to be at
  least one byte, so they end; but their own recursion is in modules that are
  not checked.
- the rules of transactions, blocks and policy (`Transaction`, `Block`,
  `Policy` on both chains), the signature digests and encodings, and the
  older library code (`Haskoin.Script.*`, `Haskoin.Transaction.*`,
  `Haskoin.Block.Merkle`, ...), apart from `Haskoin.Util.Liquid`.

**Sums of amounts.** The running sums of outputs and inputs and the fees of a
block are `Integer`, and their checks against MAX_MONEY are in `Transaction`
and `Block`, which are not checked. What is proved is the last step: the
conversion of a checked amount to `Word64` (`toMoney`). The fee rates of the
policy (`feeRateFee`, `getFee`) convert with `fromInteger` and are not
covered.

## Writing code that the plugin can check

The notes in `claude-notes/liquid.md` list what breaks the plugin. In short,
for a module meant to be checked:

- match on constructors instead of reading fields with `x.field`;
- keep an invariant inside an abstract type (as `Stack` does), so that the
  proof covers every value, not only those built in checked code;
- check ranges explicitly, in `Integer` or with literals, and convert to a
  fixed-width type only a value whose range is proved;
- give each recursive function a refinement with its measure (`/ [...]`),
  and put a local function in a `where` with its own refinement: a lazy
  pattern binding (`let (a, b) = f x`) and a function inferred inside a case
  alternative can crash the plugin ("EXISTS without disjoint binds"); bind
  with `case` and lift the function to the enclosing `where` instead.
