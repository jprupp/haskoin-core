# Notes on haskoin-core

Read a file before any work on what its line names. The `notes` skill of jprupp/haskoin says how
the notes are kept.

- `working.md`: at the start of any task.
- `specs.md`: a point of behaviour that the Bitcoin specifications leave open.
- `addresses.md`: `Haskoin.Address`, addresses of extended keys, P2SH limits.
- `bloom.md`: Bloom filters, `bloomCreate`, matches on each chain.
- `keys.md`: `fromWif`, `fromMiniKey`, Base58 extended keys, `verifyCashSchnorr`.
- `node-clients.md`: the JSON-RPC and ZeroMQ clients (`Haskoin.Bitcoind.*`), node specs.
- `psbt.md`: `decodePsbt`, `signPsbt`, `finalizePsbt`, differences from Core.
- `sha256.md`: the SHA-256 kernel in C, its benchmarks and checks.
- `signing.md`: `signTx`, `signInput`, `verifyStdTx`, `judgeInputs`, shared digests.
- `slip39.md`: SLIP-39 shares and the sources of their test values.
- `ticks.md`: Bitcoin Cash one-minute blocks, ticks and subsidy.
- `test-helpers.md`: `testIdentity` and the identity tests, a test of a `Spec` helper.
- `warpy.md`: the dependency on warpy and the JSON-RPC client built on it.
- `performance.md`: speed, allocation, benchmarks, a test of a cost.
- `tests.md`: writing or running a spec, Bitcoin Core in tests.
