# Performance

The speed and the allocation of the library: what makes the release build
slow, how to build and compare the benchmarks, and how to test a cost.

- bytewise's `encode` writes into one buffer of the exact size, which `byteSize` gives. A type without
  its own `byteSize` is written twice, once to count and once to write: give the hot types a
  `byteSize` (as `Tx`, `TxIn`, `TxOut` and the hashes have). persist, used before, allocated a 64 KiB
  chunk for each `runPut`, so a tiny value cost about 400 ns.
- The release build of the benchmarks, apart from `haskell-dev`:
  `stack build --bench --no-run-benchmarks --work-dir .stack-work-bench`; `stack bench` runs them.
  Git ignores that folder; `stack sdist` takes the same `--work-dir`. Under
  `systemd-run`, a pattern `-p '$2 == "x"'` must be written `$$2`.
- A refactor that should change no compiled code (an `INLINE` writer): in a copy, `cmp` the `.dump-simpl` files of
  `stack build --ghc-options '-ddump-simpl -dsuppress-all -dsuppress-uniques -ddump-to-file'` before and after.
- A test of a cost counts the bytes the work allocates, never its time: `growsAtMost` of
  `test/Haskoin/Cost.hs` measures the work at a small size, and lets the large size allocate a factor of
  that, under an allocation limit that stops wrong code at the bound. Linear, not quadratic: 4 times the
  size, factor 8. Refused at once: 10 times the size, factor 2. Check that the wrong code fails: a scan
  that allocates nothing (a loop over unboxed bytes) passes any count, so put the bug in and see.
  The factors must hold under the release build too (optimisation allocates less, in other places).
- To time examples, run the built `spec` with `--match "/Module/" --times`: the seconds that
  `haskell-dev test` prints change with the load of the machine.
- Benchmarks without Stack: `hl.doBenchmark` on the flake's package, then its `.env` in
  nix-shell with cabal-install and hpack added; the flake's devShell has no tasty-bench. The bench is
  linked without `-rtsopts`, so pass no `+RTS` flags.
  Check for SHA instructions before comparing processors.
- A loop over the bytes of a `Text` or `ByteString` in a function that is not inlined: put a bang on
  the array (and the other arguments). Lazy, the array was evaluated again for every byte, with a frame
  of every variable saved and read back (`imulq` between `movq`s to `(%rbp)` in `-ddump-asm`): 16 ns
  for a Base58 digit instead of 8 (`Haskoin.Address.Reader`, Dec 2026). Allocation did not show it.
- Never mark a writer with a loop (`pokeSegWit`, `pokeCashAddr`) INLINE: inlined late into `addrWriter`,
  its loop floated to top level with boxed arguments and no worker, and Bech32 ran at twice the cost per
  byte (Core dump, Dec 2026). Small helpers (`pokeGroups`, the checksum steps) may be INLINE.
