# Liquid Haskell

The flag `liquid`, `scripts/liquid.sh` and the modules that the plugin checks
(`Haskoin.Util.Liquid` and the ones that opt in after it).

## Running it

- Any run of the plugin goes through `scripts/liquid.sh` (6 GB cap, no swap,
  `-j1`, 600 s). An uncapped run once took 26 GB on one module and killed the
  machine. Extra `stack build` arguments go after the script name.
- Build and plugin settings: Liquid Haskell 0.9.12.2.1 and its dependencies are
  all in nightly-2026-10-28; no extra-deps. Its first build takes 5 minutes.
- The work folder is `.stack-work-liquid`; the plugin writes `.liquid/` folders
  next to the sources (ignored by git).
- A run that the cap stops ends with exit 143 and no LIQUID line for the last
  module; `journalctl --user | grep oom-kill` confirms it.

## What breaks the plugin (0.9.12.2.1)

- Panic "addC: malformed constraint" with a `get`-like field: a field name
  shared by several records, read with `x.field`. 18 of the old modules.
- Out of memory: a derived `Generic` instance of a large sum type. 50
  constructors take 5.6 GB, 150 more than 6 GB (`ScriptOp`,
  `Haskoin.Script.Common`). `Haskoin.Script.Standard` passes 600 s.
- "Constraint with free vars" or "sort Word8 is not numeric": add
  `-fplugin-opt=LiquidHaskell:--prune-unsorted` to the module (fixed
  `Mnemonic`, `Signature`, `Extended.Internal`; `Helpers` then overflows).
- `Haskoin.Util.Direct`: positivity of `RuntimeRep`; passes with
  `-fplugin-opt=LiquidHaskell:--no-positivity-check`.
- With `-O` the strict fields of small types are unpacked and a refined `data`
  panics ("wrapper and worker"); the script builds with `--fast`.

## What the plugin sees

- Termination and totality are checked only for functions with a `{-@ @-}`
  signature; a termination failure reads "Liquid Type Mismatch".
- `fromIntegral` is the identity in the logic and `Int`, `Word*` and `Int*`
  are unbounded integers: a narrowing or a wrap-around is accepted wrongly.
  `Word8` has no bounds unless the module states `invariant`.
- `x.field` (OverloadedRecordDot) loses the refinement of the field; pattern
  match on the constructor instead.
- Bytes: `bslen` with `B.length`, `B.index`, `B.take`, `B.drop` specs ship.
  `Vector` and `Seq` have none: declare a `measure` and `assume` the specs.
