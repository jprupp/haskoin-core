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
  `--match "/Haskoin.Block/asert/"` narrows it)
- Documentation: `haskell-dev docs`
- `haskell-dev` is a script of [jprupp/tools](https://github.com/jprupp/tools),
  shared with the other packages, and not a file of this repository. It must
  be on the `PATH`. Its settings for this package are in `haskell-dev.toml`.
  A change to the script itself is a change to jprupp/tools.
- `stack build`, `stack test`, `stack haddock` and `stack bench` are the
  release build. Do not mix them with `haskell-dev` in one session. With no
  source changed, a switch builds nothing and keeps the objects of the other
  flags; after a change, it compiles everything again.
- `haskell-dev` builds without optimisation. Never time the library with it:
  the benchmarks run with `stack bench`, as the README says.

## Keep the documentation up to date with every change

Every change to this repository must update all the documentation it affects,
in the same commit or pull request. A change is not finished until its
documentation is. Before you finish, check each of these and update what the
change touches:

- `README.md`: features, installation steps, examples, configuration,
  tutorials, module overview and caveats. Code examples must still compile
  against the new code, and version numbers in examples must name the current
  release.
- `CHANGELOG.md`: describe the change under the next version.
- Haddock in `src`.
- Module headers and declaration comments: add Haddock for every new
  declaration, and fix comments that the change made wrong.

If a change needs no documentation update, say so explicitly when you report
the change, with the reason.

## How to write documentation here

Documentation explains the purpose and spirit of the code, not only its
behaviour. For every module and every significant type or function, say what
problem it solves and why it is designed the way it is, including the trade-offs
and the alternatives it rejects. A reader should come away knowing when to use
it and when not to. Keep to the structure the README already has, and put new
material in the section where a reader would look for it.

## Line length

Every line of code must be shorter than 120 columns. This covers Haskell
source, tests, `package.yaml` and cabal files, CI workflows, scripts, and the
code examples in the documentation. Break long expressions, type signatures
and import lists over several lines rather than letting them run on.

- **Long strings:** split them over several lines in the least cluttered way
  that works. Pick the form that leaves the fewest quotes, backslashes and
  operators on the page:
  - `unwords [...]` or `unlines [...]` for messages and prose, one piece per
    line;
  - string gaps for text that has to stay a single literal, with a backslash
    at the end of one line and another at the start of the next:

    ```haskell
    msg =
      "The first part of a long message, \
      \and the rest of it."
    ```

  - `<>` only when neither of those reads better.
- **Long constants:** split them too, even when they have no natural break,
  such as hexadecimal test vectors, keys, hashes and base64 data. Cut them into
  pieces of equal width so that they line up, and join them with string gaps
  or `mconcat`.
- **Exceptions:** sometimes a line cannot be split because of a limitation of
  the language or of a tool, for example a generated file such as
  `stack.yaml.lock`, a URL or other value that a tool reads only on one line,
  or a format with no way to continue a line. Leave such lines long, but keep
  them rare, and add a comment explaining why where the format allows one.

## Embedded scripts

Put multi-line scripts in their own files whenever possible, rather than
embedding them in other files: for example, move a long `run:` block of a
GitHub Actions workflow into a script under `scripts/` and call it from the
workflow. A script in its own file can be read, linted and run on its own.

When a script has to stay embedded, lay it out to be read: one command per
line, indentation that shows its structure, a comment for any step that is not
obvious, and no long chains of commands joined with `&&` or `;` on one line.

## Checks

Build the documentation with `haskell-dev docs` and make sure it has no
warnings about broken markup. The command ends with a check of the comments:
a change must add nothing to what that check reports. CI builds the
documentation too, with `stack haddock`, on Ubuntu 26.04 with its packaged
libraries.

List the lines of 120 columns or more with
`git ls-files '*.hs' '*.yaml' '*.cabal' '*.md' | xargs grep -n '.\{120,\}'`,
and fix every one that is code and is not one of the exceptions above.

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
- `claude-notes/sha256.md`: the SHA-256 kernel in C, its timing and checks.
- `claude-notes/signing.md`: `signTx`, `signInput`, `verifyStdTx`, `judgeInputs`, shared digests.
- `claude-notes/slip39.md`: SLIP-39 shares and the sources of their test values.
- `claude-notes/store-data.md`: Haskoin Store data formats and client (`Haskoin.Store.*`).
- `claude-notes/ticks.md`: Bitcoin Cash one-minute blocks, ticks and subsidy.
- `claude-notes/test-helpers.md`: `testIdentity` and the identity tests, a test of a `Spec` helper.
- `claude-notes/warpy.md`: the warpy codecs (`Haskoin.Store.Api.*`), the pin of warpy.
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
- `test/BitcoinCore.hs` and `test/BitcoinCashNode.hs` are the helper modules
  of the test suite: they need podman-test, which the library must not. They
  run the nodes for `PsbtSpec`, `BchnTokensSpec` and `test/Haskoin/Bitcoind/` (node-clients.md).
- A new module: `stack build --dry-run` writes `haskoin-core.cabal` again in
  under a second, without a build. The file is tracked, so it is part of the
  change.
- A string gap (a backslash at the end of a line) in a module with `{-# LANGUAGE CPP #-}`: cpp joins the lines
  and the literal is silently wrong, as a table of `decodeHex` was. Drop CPP where no `#if` needs it.
- A change of a function that a README example calls: nothing compiles
  the README. Copy the example into a `main` and build it with
  `stack exec -- ghc -O0`, then run it for the `-- =>` lines.
- "This binding for `idx` shadows the existing binding": a local named `idx`
  hides the `idx` of path indices that `Haskoin` exports. Rename the local.
- "Non type-variable argument in the constraint: HasField": a local function
  without a signature uses `x.field` on its argument. Give it a signature, or
  write the expression where it is used.

### Running the checks

- A type and a constructor of the same name: write `t'Name'` in Haddock, or
  the check of `haskell-dev docs` counts it as ambiguous.
- `haskell-dev docs` fails only on a problem that `known-doc-problems.txt`
  does not list, and CI runs the same check. A problem it reports as gone is
  fixed: take its line out of the file in the same change.
- A probe with `stack exec -- runghc` or `ghc` uses the library as last built: run `haskell-dev build` first,
  after any change (a reverted fix too), or it fails "Could not load module Haskoin ... missing dependencies".
- "haskell-dev: not in a git repository", in a copy of the tree made with
  `git archive`: run `git init` in the copy. No commit is needed.
- `haskell-dev test Script` also runs the Podman specs whose names hold the
  word, for minutes: add `--match "/Haskoin.Script/"`.
- `--match "/Module/name/"` runs nothing unless `name` is the whole name of
  a `describe`. Without slashes, a part of the name is enough.
- The long-line check of the whole tree prints about 1430 old lines. CI
  checks the added lines only: `check-long-lines master` (jprupp/tools) does
  the same on commits, `git diff -U0 | grep '^+' | awk 'length > 120'` before.
- Speed, allocation, a benchmark or a test of a cost: `claude-notes/performance.md`.
  Writing or running a spec: `claude-notes/tests.md`.
