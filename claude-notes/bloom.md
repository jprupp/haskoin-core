# Bloom filters

`Haskoin.Network.Bloom`: the BIP 37 filter as a data structure (the store's
event filter), the match of a transaction against it on each chain, and
their tests. The P2P messages and the match of a block are gone (in git
history, before commit d9b28c4f).

## Where the two nodes differ

- Bitcoin Cash Node does not match as Bitcoin Core, in two places, both
  behind `cashRules`: the token prefix taken off an output
  (`lockingScript`), and a multisig of 16 keys at most, each a direct push
  (`paysToKeys`).
- Before a change of the match, read both nodes: `IsRelevantAndUpdate` in
  `bloom.cpp`, and `Solver` in
  `script/solver.cpp` (Bitcoin Core) and `script/standard.cpp` (Bitcoin
  Cash Node). The same names hide other rules.
- The halves of `bloomRelevantUpdate` are `matchOutputs` and `matchInputs`.

## bloomCreate

- A guard comes before every conversion. `truncate` of an infinite or
  not-a-number `Double` to `Int` gives 0 without optimisation and `minBound`
  with `-O1`, and a negative size makes `S.replicate` throw when the filter
  is used.

## Tests

- A token genesis spends an output of index 0: the category is the id of
  that output's transaction.
