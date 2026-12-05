# The move of the store's API onto warpy

The codecs of warpy (`Haskoin.Store.Api.Params`, `Haskoin.Store.Api.Json`,
`Haskoin.Store.Api.Json.Binfo`), their specs (`test/Haskoin/Store/Api/`),
and the dependency on warpy. The plan of the move is section 13 of warpy's
`DESIGN.md`.

## The dependency

- warpy is an `extra-deps` entry by git commit in `stack.yaml`. To move the
  pin, change the commit and run `stack build --dry-run`, which rewrites
  `stack.yaml.lock`; then `haskell-dev build` builds warpy in the snapshot.

## Parameters

- The text a codec must read is what the store's server gives `parseParam`:
  `parseParam net . T.splitOn ","` (`paramOptional`, `paramCapture` in
  haskoin-store's `Web.hs`); the client joins `encodeParam` with commas. So
  an empty list goes out as `""` and is refused: a round trip of a list must
  go through the joined text, not `encodeParam >>= parseParam`.
- Where `encodeParam` is `Nothing` a codec's `refuse` gives the reason, and
  `render` must still be total. `commaList` also refuses `[]`, which
  `encodeParam` writes as `""`: `renders` of `ParamsSpec.hs` allows that.

## JSON

- The checks of `/health` and the `total` of `/dbstats` add a `text` that the
  type's own JSON lacks: `withText` (warpy's `withFields`) in `Json.hs`.
- `matching` stops the program on a schema with a charset (`decimalString`,
  `hexString`): give a pattern to `string` and say the digits in it.
- Integer schemas take exact type bounds (`boundedSchema Word64`, with
  `RequiredTypeArguments`): warpy writes the OpenAPI format only for them.
- `codecLaws` and `codecMarshalLaws` of `test/Haskoin/Store/Laws.hs` check a
  codec: `conforms`, and the bytes against the store's encoder.

## Tests

- `haskell-dev test` refuses `--qc-max-success`. For more cases, build, then
  run `.stack-work/dist/x86_64-linux/ghc-9.12.4/build/spec/spec --match
  "/Haskoin.Store.Api" --qc-max-success=2000`.
