# The hashes of the coin set

`Haskoin.Crypto.MuHash`, `Haskoin.Crypto.EcMultiset`,
`Haskoin.Validation.UtxoHash`: what they cost, the C kernel, their tests.

## Cost

- Measure with `stack bench --work-dir .stack-work-bench --benchmark-arguments '-p utxo-hash'`
  (a work dir of its own, so the `haskell-dev` objects stay). The group has
  the parts of a MuHash3072 coin: its bytes, the number of an item, a product.
- Do not edit `src/` while that build runs: GHC reads each module when it
  compiles it, so the timings mix the old and the new code.
- Per coin (loaded machine): MuHash3072 3.9 µs, 2 kB; EC multiset 19 µs,
  7 kB, nearly all in libsecp256k1 (`itemPoint`, `combinePubKeys`).
- A product in `cbits/muhash.c` costs 1.7 µs, `mpn_mul_n` of GMP 0.9 µs.
  Tried in C, all slower or equal: comba, a second Karatsuba step,
  `-mbmi2 -madx`, two rows at a time. GMP from C would need GHC's GMP backend.

## Tests

- `haskell-dev test MultisetHash` (the node's vectors; the kernel against
  `Integer` arithmetic) and `haskell-dev test UtxoHash` (the bytes of a coin
  against the serializer, and the Podman specs against both nodes): 1 minute.
- The ChaCha20 of the kernel is checked against crypton's in the property
  "the number of an item is its ChaCha20 stream".
