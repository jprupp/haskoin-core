# Validation

`Haskoin.Validation` and the modules under it (both chains), the multiset
hashes (`Haskoin.Crypto.MuHash`, `EcMultiset`), their specs under
`test/Haskoin/Validation/`, and `doc/validation/`. The layout and the design
are in `doc/validation/README.md`: read its "Layout" and "Tests" first.

## Specs that run a node in Podman

- Six specs start a regtest node through podman-test: `PsbtSpec`,
  `BitcoinCore.CoreSpec`, `BitcoinCore.CoreScriptSpec`,
  `BitcoinCashNode.NodeSpec` and the `UtxoHashSpec` of each chain. The
  helpers are `test/BitcoinCore.hs` and `test/BitcoinCashNode.hs`.
- Their time, with the images built: Bitcoin Core `UtxoHash` 31 s and
  `CoreScript` 30 s (its group "Taproot"), `Psbt` 17 s, Bitcoin Cash Node
  `UtxoHash` 6 s, `Node` 3 s. They are most of the 90 s of `haskell-dev test`.
- `haskell-dev test BitcoinCore.Core` runs `CoreScript` too: the word
  matches both module names.

## What the nodes check

- `getblocktemplate` in proposal mode runs every rule of a block but the
  proof of work: a block built in a spec needs no mining for it. `submitblock`
  checks the proof of work: mine the header first (`mineBlock`), as
  `BitcoinCore/UtxoHashSpec.hs` does.
- `gettxoutsetinfo <hash_type> <height>` needs the node started with
  `-coinstatsindex=1` and its index synced to the tip: wait on
  `getindexinfo coinstatsindex` (`waitForIndex` of the `UtxoHashSpec`s).

## Test vectors from outside the tree

- Pending without the variable: `HASKOIN_CORE_SCRIPT_ASSETS` (the file
  `script_assets_test.json` of qa-assets, read by `BitcoinCore/InterpreterSpec`)
  and `HASKOIN_BCHN_SOURCE` (a checkout of Bitcoin Cash Node 29.2.0, read by
  `BitcoinCashNode/VmbSpec` and `NumberSpec` under `src/test/data`).
- Every file of `data/` is read by a spec; `data/utxo-commitments/` only by
  `scripts/utxo-commitments-test.sh`, so the package does not ship it.

## Writing a test

- A failing `shouldBe` on a value that holds blocks, a `ChainState` or a coin
  set prints and diffs all of it: a test process of `PinnedSpec` grew to
  25 GB. Compare small projections (a height, a commitment, a reason) and
  run a new test under a memory cap.

## The map of the chain (`NodeFiles.ChainMap`)

- Regtest files of Bitcoin Core with reorganisations: `data/regtest` (its
  README lists each case by height). `ChainMapSpec` loads them and exports
  `mapMatchesNode`, which both `SnapshotSpec`s run on their node's files.
- Memory: `scripts/chainmap-memory.sh` on the release build. With `+RTS -s`
  do not add `-T`: it silences the report. 260 bytes a block, a peak of
  472 MB for a million blocks (the tables of the files and their `mconcat`).

## Duplicates to know of

- The two `UtxoHashSpec`s each define `waitForIndex`, `asText` and `hexOf`;
  `test/BitcoinCore.hs` and `test/BitcoinCashNode.hs` each have `rpc` and
  `receiveAll`. A fix to one belongs in the other too.
- `Haskoin.Validation.Merkle` and `Haskoin.Block.Merkle` both compute a
  Merkle root; validation uses its own, which reports the mutation that the
  nodes refuse.

## The audit cases of Bitcoin Cash (`AuditSpec`, `AuditNodeSpec`)

- A case added or changed in `AuditSpec.hs`: record the node again with
  `HASKOIN_AUDIT_RECORD="$PWD/data/bchn_audit_verdicts.json" haskell-dev test AuditNode`
  (18 s), then run `haskell-dev test BitcoinCashNode.Audit`. A mismatch
  there is a difference with the node, not a stale file.
- A change of the library that moves a result or a cost of a script fails
  `AuditSpec` on the digest of the input scripts, kept as the third field of
  each verdict: record again only once the change is known to be the node's.
- Regtest of Bitcoin Cash Node starts BIP 68 and the median time past at
  height 576, `OP_CHECKLOCKTIMEVERIFY` at 1351, and never asks for the
  height in the coinbase; the library does from block 1. A differential test
  of a block must be above 1351 (`AuditNodeSpec` mines 1401 blocks first).
- A transaction of at most 201 bytes of locking script and under 65 bytes
  in all is refused (`bad-txns-undersize`): pay to a key hash in a test.
## The audit against Bitcoin Core (`AuditSpec`, `AuditScriptSpec`)

- What was compared and found: `doc/validation/audit-bitcoin-core.md`. Both
  specs start nodes, as the six above. More random scripts:
  `HASKOIN_AUDIT_FUZZ=30000,7,4` (candidates, seed, cases of each verdict;
  15 minutes) and `HASKOIN_AUDIT_LOG=file` for every verdict compared.
- A fault that the random scripts should find and do not: its cases share a
  verdict with commoner ones and are not chosen. Give them a name of their
  own with `sub`, which `select` chooses by, as the limits of `genLimits`.
- An output that is not standard: pay it in a transaction given to
  `generateblock`, which takes what the mempool refuses (`fundCases`).
- Regtest halves the subsidy at height 150: a coinbase built for a block
  above it claims `blockSubsidy`, or the node answers `bad-cb-amount`.
- A block with two inputs whose scripts fail: the node with `-par=4` reports
  either. Compare only that the refusal is of a script (`countedBlock`).
- The time of a block is the clock or the median time past and a second,
  whichever is more: after `setmocktime`, six blocks have that time and the
  seventh a second more. `timeSpec` sets the clock every six blocks.
- `testmempoolaccept` refuses a high fee rate as `max-fee-exceeded`, which
  is no rule of the mempool: pass 0 as its second argument (`nodeVerdict`).
- `getblocktemplate` in proposal mode ignores bytes after the block, and
  answers an RPC error when it cannot read it (`nodeBytes`).
- `script_assets_test.json` (9 MB, 2,244 cases) is at
  `raw.githubusercontent.com/bitcoin-core/qa-assets/main/unit_test_data/`.

## The differential fuzzer (`Fuzz`, `FuzzSpec`, `scripts/fuzz.sh`)

- `doc/validation/fuzzing.md` says how it works and its rules. A difference
  of a run: the log names case and seed; `scripts/fuzz.sh CHAIN KIND 1 SEED N`
  runs it alone. Long runs: copy the spec binary first, or a rebuild changes it.
- The spec hangs with no CPU (threaded RTS): a header whose Merkle root is
  computed from a `Block` of that same header loops. Use `merkleOf`.
- The regtest of Bitcoin Cash Node enforces BIP 65, 66 and 68 only from 1351,
  1251 and 576, and BIP 34 never: below 1351 its blocks differ from the library.
- A node never stores a coin whose script begins with `OP_RETURN` or is over
  10,000 bytes: a view that holds one gives `input-scriptpubkey-unspendable`
  where the node says `missing-inputs`.
