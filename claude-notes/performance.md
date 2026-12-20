# Performance

The speed and the allocation of the library: what makes the release build
slow, how to build and compare the benchmarks, and how to test a cost.

- `runPut` of persist allocates a 64 KiB chunk and shrinks it to the exact size (read in the source of
  persist 1.0.0.0), so a tiny value costs about 400 ns, as the benchmark showed. A hash of a transaction
  or a header pays it: write one buffer for a whole message, not a `runPut` for each field.
  No sized put exists in persist 1.0.
- The release build of the benchmarks, apart from `haskell-dev`:
  `stack build --bench --no-run-benchmarks --work-dir .stack-work-bench`; `stack bench` runs them.
  Git ignores that folder; `stack sdist` takes the same `--work-dir`. Under
  `systemd-run`, a pattern `-p '$2 == "x"'` must be written `$$2`.
- A refactor that should change no compiled code (an `INLINE` writer): in a copy, `cmp` the `.dump-simpl` files of
  `stack build --ghc-options '-ddump-simpl -dsuppress-all -dsuppress-uniques -ddump-to-file'` before and after.
- A test of a cost: `timeout` around `evaluate`, as `taprootCostSpec` of
  `PsbtSpec.hs`. Size it so that the wrong code is well over the limit and
  the right code takes a small part of it. It must hold under the release
  build too (Stackage builds with optimisation, on a slower builder), so
  leave a wide margin.
- To time examples, run the built `spec` with `--match "/Module/" --times`: the seconds that
  `haskell-dev test` prints change with the load of the machine.
