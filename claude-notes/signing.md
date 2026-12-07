# Signing and verifying transactions

The signer and the verifier of whole transactions: `signTx`, `signInput`,
`verifyStdTx`, `judgeInputs` (`Haskoin.Transaction.Builder` and
`Builder.Sign`) and the digests they use (`Haskoin.Script.SigHash`,
`Haskoin.Transaction.Taproot`). The PSBT code has its own file.

## Cost

- A new digest for an input: the function that ends in `With`, on the hashes
  that the inputs share: `spent.sigHashes` and `spent.taproot` of
  `SpentCoins` in the verifier and `judgeInputs`, `sigHashes` and
  `taprootCoins` in `signTx`. A function that takes the `Tx` hashes it whole.
- A new read of an input by its index in `verifyInput` or `judgeInputs`: the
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

## Tokens of Bitcoin Cash

- Where the tokens of a coin enter a digest: the `Just` branch of
  `makeSigHashWith` (`Builder/Sign.hs`). The signer, `verifyInput`,
  `judgeInputs`, `mergeScripts` and `countMulSig` all pass the tokens of the
  coin there: a new caller must too, never `Nothing` for a coin of BCH.
- `data/bchn_token_sighash.json` is a filter of the node's
  `src/test/data/vmb_tests/bch_2025_standard/core.signing-serialization.vmb_tests.json`
  (coin with tokens, single ECDSA signature). Each unlocking script pushes
  the preimage, signature, redeem script: the digest is sha256d(preimage).
- Against the node: `haskell-dev test BchnTokens` (`BchnTokensSpec`, 2 s).
  Outputs with tokens of 15,000 satoshi pass the dust rule. A signature
  without the tokens: "16: mandatory-script-verify-flag-failed (Signature
  must be zero for failed CHECK(MULTI)SIG operation)".
- To see the token tests fail: `B.take 0 prefix` in that `Just` branch;
  three examples of "Coins of Bitcoin Cash that hold tokens" fail.
- A coin of BCH whose field starts with 0xef and does not parse: `judgeInputs`
  says `InputBadTokenPrefix`.
  The regtest node can only hold one made before activation: the second group
  of `BchnTokensSpec` starts it with `-upgrade9activationheight=200` (and 10-12).
