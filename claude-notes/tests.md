# Tests

Writing and running a spec: what a comparison of transactions misses, the
generators that sign, Bitcoin Core in the tests, slow specs and memory caps.
The shared helpers are under `## Working notes` of `CLAUDE.md`; the identity
tests are in `test-helpers.md`.

- `==` and `shouldBe` on a `Tx` do not see how the witness list is written
  (`txContent`). A test of that form compares the field `witness`.
- A new refusal of `signTx` or `signInput`: the generators of
  `Util/Arbitrary/Transaction.hs` and `Spelling.hs` sign with them, and the
  property tests then fail with an `ErrorCall`. Make the generators avoid it.
- Calls to Bitcoin Core in the tests are positional: check the order in the
  RPC `help METHOD`. `walletcreatefundedpsbt` takes a lock time before options.
- A wallet of a node hears of a new transaction or block after the call that
  made it answers: before another wallet funds or signs a spend of it, call
  `syncwithvalidationinterfacequeue` (`settled` of `PsbtSpec`), or the
  input stays unsigned.
- A spec that becomes the longest share of `haskell-dev test`: add its module
  to `slow-specs` in `haskell-dev.toml`, and each top `describe` of it runs
  in a process of its own. Split a long `describe` to spread it further.
- A run under a memory limit: run a new test under a cap
  (`systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 --`): a
  failing one can use all the memory of the machine.
- A test of the order of a type that defines `compare` only: with this GHC
  `a < b` calls `compare b a`. State the order with `compare` in both
  directions, as `sortsBefore` of `ExtendedSpec.hs`.
- The JSON of every type, request and answer of a node is recorded in
  `data/json_written.txt` and `data/json_read.txt`, which `JsonRecordSpec`
  compares with the code. A new type with JSON gets values and documents
  there; `HASKOIN_RECORD_JSON=1` makes the files again. A refusal is
  recorded with its text when the text is not the JSON library's: a new one
  goes to `ownTexts` of that spec. Values too large for the files are made
  in its `largeValues`.
