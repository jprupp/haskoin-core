# Signing transactions

The signer of whole transactions: `signTx`, `signInput`, `mergeTxs`
(`Haskoin.Transaction.Builder` and `Builder.Sign`) and the digests they use
(`Haskoin.Script.SigHash`, `Haskoin.Transaction.Taproot`). The PSBT code has
its own file. The verifier `verifyStdTx` is a test oracle of the suite only
(`test/StdVerify.hs`): the library validates nothing.

## Cost

- A new digest for an input: the function that ends in `With`, on the hashes
  that the inputs share: `spent.sigHashes` and `spent.taproot` of
  `SpentCoins` in the oracle, `sigHashes` and `taprootCoins` in `signTx`. A function that takes the `Tx` hashes it whole.
- A new read of an input by its index in `verifyInput` of the oracle: the
  vectors `spent.coins` and `spent.spends`. `!!` or `length` on a list of
  the transaction, for each input, takes time by the square of the inputs.
- `signTx` signs each input on its input script and witness stack
  (`signSpend`, `spendInput`, `taprootKeyWitness`) and puts the transaction
  together once. `signInput`, `buildInput` and `signTaprootInput` run the
  same code for one input. A wrong number of stacks is told last, as before.
- The timed tests, 1000 inputs and 200,000 outputs in under eight seconds
  for each caller: `sharedHashesCostSpec` of `TaprootSpec.hs` (Taproot) and
  of `TransactionSpec.hs` (SegWit version 0 and Bitcoin Cash). The outputs
  make the margins that the comment of each states: keep them many.
- To see the timed tests fail: `(txSigHashes hashes.tx).hashOutputs` for
  each hash in `txSigHashCashTokenWith`, and in `taprootSigHashWith` the
  five hashes again from `hashes.inputs` and `hashes.outputs`. The run
  takes 6 minutes with `stack test`: the fixtures are built untimed.
- `mergeTxs` merges each input on its input scripts (`mergeScripts`, with
  `txSigHashes` of the first transaction) and puts the transaction together
  once. `mergeTxInput` runs `mergeScripts` for one input. Its timed test is
  on Bitcoin Cash: on Bitcoin the legacy digest is the square by design.
- A loop over the inputs whose work calls libsecp256k1 many times for each
  input: a left fold (`foldM`, as in `mergeTxs`), not `mapM` of `Either`.
  The bindings use `safe` foreign calls, which take longer on a deep stack:
  `mergeTxs` of ten transactions of 2000 inputs took 1.07 s, and now 0.40.
- Not done: a legacy multisig computes its digest again for each key that a
  signature is tried against (`countMulSig'`, `spendInput`, `mergeScripts`).
  Bitcoin Core keeps it by hash type (`SigHashCache`). `countMulSig` is for
  one input.
- Not done: `matchTemplate` (in `findInputIndex` and `mergeTxs`) looks for
  the coin of each input from the start of the list. It is fast only when
  the coins or the signing parameters come in the order of the inputs.
