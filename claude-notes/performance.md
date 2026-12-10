# Performance

The speed and the allocation of the library: what makes the release build
slow, how to build and compare the benchmarks, and how to test a cost.

- A function that calls `decodeDirect` (or `wholeTx`) without its bytes
  argument, and is not `INLINE`, is nine times slower on the release build,
  as `decodeTx` was. Write `f bytes = ... bytes`.
- `encodeDirect (serialize x)` where the `serialize` of x's type is not `INLINEABLE` allocates twice what
  `runPutS` does. Add the pragma, and check with the bench group `serial`.
- The release build of the benchmarks, apart from `haskell-dev`:
  `stack build --bench --no-run-benchmarks --work-dir .stack-work-bench`.
  Git ignores that folder; `stack sdist` takes the same `--work-dir`. Under
  `systemd-run`, a pattern `-p '$2 == "x"'` must be written `$$2`.
- A refactor that should change no compiled code (an `INLINE` writer): in a copy, `cmp` the `.dump-simpl` files of
  `stack build --ghc-options '-ddump-simpl -dsuppress-all -dsuppress-uniques -ddump-to-file'` before and after.
- A test of a cost: `timeout` around `evaluate`, as `taprootCostSpec` of
  `PsbtSpec.hs`. Size it so that the old code is 4 times over the limit and
  the right code takes a tenth of it at most, both built with `stack test`
  too: Stackage builds with optimisation, on a builder twice as slow.
- The seconds that `haskell-dev test` prints change with the load of the
  machine: 3 to 9 for one spec. To time examples, run the built `spec` of
  `.stack-work/dist` with `--match "/Module/" --times`.
