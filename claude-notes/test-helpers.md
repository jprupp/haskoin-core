# The identity helpers and their spec

`testIdentity` and the five tests it makes (`src/Haskoin/Util/Arbitrary/Util.hs`),
which every spec calls with its boxes, and the spec that defends them
(`test/Haskoin/Util/Arbitrary/UtilSpec.hs`).

## A test of a helper that makes a `Spec`

- Run the `Spec` inside a test: `evalSpec` then `runSpecForest`, of
  `Test.Hspec.Runner` (hspec 2.10 or later), as `outcomes` of the spec does.
  The run takes nothing from the command line: with `--match` given to the
  suite, its examples still run. `specResultItems` gives each example with
  its groups, its name and whether it failed.
- A new rule of a helper: add a type with that one fault to the spec, and
  state which example fails. The types there hold one byte, and a fault
  shows on the byte 3 only, so the generator decides whether it shows.
- A property under `prop` in the `defaultConfig` of `outcomes` runs 100
  cases at the sizes 0 to 99, in order; `test/SpecHook.hs` does not reach
  it. A generator made with `sized` gives the same values on each run:
  `largeOnly` of the spec uses this to show a fault at the sizes above 49.
- A rule between two forms of a type (the two JSON encoders, an instance
  against `Persist`) needs a type whose forms are each right and differ:
  `ExtraMember`, `WrongRead` and the like. `WrongEncoding` writes
  another value, which an identity sees already.
- A `SerialBox` needs the `Persist` class only.

## What a changed helper can show

- No test fails when `testMarshal` loses one of its two lines: `unmarshalLazy` is `unmarshal`
  on the strict bytes. Do not look for such a test again.
- Do not compare the text of `show` in a helper. Three types come back from
  a write and a read equal by `==` with another text, by design: `Tx`,
  `Block` (the working note on `txContent`) and `XOnlyPubKey` (the parity
  byte).
- A type whose `==` leaves fields out gets a test of its fields in its own
  spec.
- No parser of a text value passes over a difference: a mutant of a
  `marshalEncoding` that writes text fails the identity, not the comparison
  of the encoders. Only an object with a member more shows that rule.
- To see that a test of the spec can fail, change one line of a helper and
  run `haskell-dev test Arbitrary`: it runs this spec alone.
