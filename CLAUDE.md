# Instructions for Claude

## How this file is kept

This file is loaded into every session, so each line costs tokens every time.
Everything above the feature notes is the rules: only the maintainer changes
them. If a change makes a rule out of date, say so in your report and leave
the rule alone. Claude owns the feature notes (the files of `claude-notes/`
and their index) and the working notes, and keeps them without asking:

- **Before the work**, read each file of `claude-notes/` that the index names
  for the task, before you read the code.
- **At the end of a task**, follow `claude-notes/README.md` to add, change or
  delete a note, and name each change in one line of your report.

## Build and test

- Build: `haskell-dev build`
- All tests: `haskell-dev test`
- One spec: `haskell-dev test Psbt` (a word of the module name;
  `--match "/Haskoin.Block/merkle trees/"` narrows it)
- Documentation: `haskell-dev docs`
- `haskell-dev` is a script of [jprupp/tools](https://github.com/jprupp/tools),
  shared with the other packages, and not a file of this repository. It must
  be on the `PATH`. Its settings for this package are in `haskell-dev.toml`.
  A change to the script itself is a change to jprupp/tools.
- `stack build`, `stack test`, `stack haddock` and `stack bench` are the
  release build. Do not mix them with `haskell-dev` in one session. With no
  source changed, a switch builds nothing and keeps the objects of the other
  flags; after a change, it compiles everything again.
- A test passes or fails on events (a message, an MVar, a count of bytes), never
  on time: no sleep, no elapsed-time bound. A `timeout` is only a backstop whose
  expiry is a failure. Avoid `threadDelay`; where it is the honest tool (pacing,
  simulated work), keep it with a one-line comment saying why.
- `haskell-dev` builds without optimisation. Never time the library with it:
  the benchmarks run with `stack bench`, as the README says.

## Documentation

A change is not finished until the documentation it affects is updated, in
the same commit or pull request. Check each of these:

- `README.md`: features, installation steps, examples, configuration,
  tutorials, module overview and caveats. Code examples must still compile
  against the new code, and version numbers in examples must name the current
  release.
- `CHANGELOG.md`: describe the change under the next version.
- Haddock: for every new declaration, and for each module header and comment
  the change made wrong.

Documentation explains the purpose and spirit of the code, not only its
behaviour: what problem a module, type or function solves, why it is designed
this way, the trade-offs, when to use it and when not. Document the current
design: no rejected alternatives and no history. Keep to the structure the
README already has, and put new material in the section where a reader would
look for it.

Build the documentation with `haskell-dev docs`: it must show no warning
about broken markup, and its final check of the comments must report nothing
new. CI builds it too, with `stack haddock`, on Ubuntu 26.04 with its
packaged libraries.

If a change needs no documentation update, say so explicitly when you report
the change, with the reason.

## Line length

Every line of code must be shorter than 120 columns: Haskell source, tests,
`package.yaml`, CI workflows, scripts, and the code examples
in the documentation. Break long expressions, signatures and import lists.
Split a long string in the least cluttered way: `unwords [...]` or
`unlines [...]` for prose, a string gap (`\` at the end of one line and the
start of the next) for a single literal, `<>` only when neither reads better.
Cut a long constant (hex vectors, keys, hashes, base64) into pieces of equal
width that line up, joined with string gaps or `mconcat`. The only exceptions
are lines a language or tool cannot split, such as `stack.yaml.lock` or a URL:
keep them rare, with a comment why where the format allows one.

List the lines of 120 columns or more with
`git ls-files '*.hs' '*.yaml' '*.md' | xargs grep -n '.\{120,\}'`,
and fix every one that is code and is not an exception.

## Embedded scripts

Put multi-line scripts in their own files whenever possible, rather than
embedding them in other files: for example, move a long `run:` block of a
GitHub Actions workflow into a script under `scripts/` and call it from the
workflow. A script in its own file can be read, linted and run on its own.

When a script has to stay embedded, lay it out to be read: one command per
line, indentation that shows its structure, a comment for any step that is not
obvious, and no long chains of commands joined with `&&` or `;` on one line.

## General

All features in haskoin-core must follow the Bitcoin specification or BIPs
exactly. If the specification or the BIPs are imprecise, then haskoin-core
must follow the bitcoin-core implementation exactly. You can ask the user
about a feature choice only if you have a strong case that there is a real
problem in the bitcoin-core implementation. In case of doubt, we want to
implement the most conservative and safest option for the end users. We
generally want to follow the bitcoin-core relay rules rather than block
validation rules.

## Feature notes

Read a file before any work on what its line names.

- `claude-notes/addresses.md`: `Haskoin.Address`, addresses of extended keys, P2SH limits.
- `claude-notes/bloom.md`: Bloom filters, `bloomCreate`, matches on each chain.
- `claude-notes/keys.md`: `fromWif`, `fromMiniKey`, Base58 extended keys, `verifyCashSchnorr`.
- `claude-notes/node-clients.md`: the JSON-RPC and ZeroMQ clients (`Haskoin.Bitcoind.*`), node specs.
- `claude-notes/psbt.md`: `decodePsbt`, `signPsbt`, `finalizePsbt`, differences from Core.
- `claude-notes/sha256.md`: the SHA-256 kernel in C, its benchmarks and checks.
- `claude-notes/signing.md`: `signTx`, `signInput`, `verifyStdTx`, `judgeInputs`, shared digests.
- `claude-notes/slip39.md`: SLIP-39 shares and the sources of their test values.
- `claude-notes/ticks.md`: Bitcoin Cash one-minute blocks, ticks and subsidy.
- `claude-notes/test-helpers.md`: `testIdentity` and the identity tests, a test of a `Spec` helper.
- `claude-notes/warpy.md`: the dependency on warpy and the JSON-RPC client built on it.
- `claude-notes/performance.md`: speed, allocation, benchmarks, a test of a cost.
- `claude-notes/tests.md`: writing or running a spec, Bitcoin Core in tests, memory caps.

## Working notes

### Where things are

- A property runs 10 cases (`test/SpecHook.hs`) and a network behaviour runs on `btc` and `bch` (`test/Chains.hs`):
  write each edge, and each kind with code of its own, as an example or a box; 10 random draws miss them.
- The helpers that the specs share are in the library, not in `test/`:
  `src/Haskoin/Util/Arbitrary/` holds the generators, and its `Util.hs` holds
  `testIdentity`, `testSerial` and `testJson`. A change there is a change of
  the public API. The helpers of one spec are at the top of its file.
- `test/Nodes.hs` runs the nodes of the test suite (with `test/BitcoinCore.hs`,
  `test/BitcoinCashNode.hs`): it needs testbed, which the library must not.
  `test/TestFlake.hs` copies the flake's files for Podman. Users: `PsbtSpec`,
  `BchnTokensSpec`, `test/Haskoin/Bitcoind/` (node-clients.md).
- A newtype with a field `get` (`LockTime`, `Satoshi`, `TokenAmount`) that an umbrella module re-exports beside
  another one needs `DuplicateRecordFields` in the umbrella (`Haskoin.Script`), or the export list fails.
- A new module: list it in `package.yaml` if it is not found by itself. Git keeps no `.cabal` file:
  `haskell-dev`, Stack and Nix write it from `package.yaml` with hpack.
- A change of a function that a README example calls: nothing compiles
  the README. Copy the example into a `main` and build it with
  `ghc -O0` in the Nix shell, then run it for the `-- =>` lines.
- "This binding for `idx` shadows the existing binding": a local named `idx`
  hides the `idx` of path indices that `Haskoin` exports. Rename the local.
- A `Network n` is read-only (module header of `Haskoin.Network.Data`): its fields are the `net*`
  fields of the hidden `Haskoin.Network.Internal`, read as `net.name` through `HasField`. In Haddock
  write `@name@`, not `'name'`, which is out of scope. A function whose `n` is only in its network
  argument takes `proxy n` with `KnownNetwork n`; only readers of `fasterBlocksTime` take a record.
- Reading a `Tx n` or `Block n` (`Persist`, `decodeTx`, `FromJSON`, a literal) needs `KnownChain n`, since Bitcoin
  Cash refuses a witness; writing does not: code that only writes uses `encodeTx`. "Ambiguous type variable"
  at a read in a spec: name the network, `decodeTx @'Btc`.
- "Non type-variable argument in the constraint: HasField": a local function
  without a signature uses `x.field` on its argument. Give it a signature, or
  write the expression where it is used.

### Running the checks

- A type and a constructor of the same name: write `t'Name'` in Haddock, or
  the check of `haskell-dev docs` counts it as ambiguous.
- `haskell-dev docs` fails only on a problem that `known-doc-problems.txt`
  does not list, and CI runs the same check. A problem it reports as gone is
  fixed: take its line out of the file in the same change.
- `haskell-dev` runs Cabal in the flake's development shell (`nix develop`), in
  `dist-haskell-dev-nix*`: a new module must be in git (`git add -N`) first.
- A probe with `runghc` or `ghc` uses the library as last built: run `haskell-dev build` first,
  after any change (a reverted fix too), or it fails "Could not load module Haskoin ... missing dependencies".
- "haskell-dev: not in a git repository", in a copy of the tree made with
  `git archive`: run `git init` in the copy. No commit is needed.
- `haskell-dev test Script` also runs the Podman specs whose names hold the
  word: add `--match "/Haskoin.Script/"`.
- `--match "/Module/name/"` runs nothing unless `name` is the whole name of
  a `describe`. Without slashes, a part of the name is enough.
- The long-line check of the whole tree prints many old lines. CI
  checks the added lines only: `check-long-lines master` (jprupp/tools) does
  the same on commits, `git diff -U0 | grep '^+' | awk 'length > 120'` before.
- Speed, allocation, a benchmark or a test of a cost: `claude-notes/performance.md`.
  Writing or running a spec: `claude-notes/tests.md`.
