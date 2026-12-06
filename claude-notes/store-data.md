# The data formats and the client of Haskoin Store

`Haskoin.Store.Data`, `Haskoin.Store.WebCommon`, `Haskoin.Store.WebClient`
and their specs (`test/Haskoin/Store/`), folded in from haskoin-store-data
5.0.0 (its commit 171a0771).

## Language

- The package is `Haskell2010`; these modules were written for `GHC2024`
  with four default extensions. Each file starts with `{-# LANGUAGE GHC2024
  #-}` and `DuplicateRecordFields`, `NoFieldSelectors`,
  `OverloadedRecordDot`, `OverloadedStrings`: a new Store module needs them.
- `-Wall` warns of a record wildcard (`Balance {..}`) that binds a field
  named as a Prelude function: `Data.hs` and `Gen.hs` import `Prelude
  hiding (head, last, max, min, sequence)` and call `Ord.max`. A field named
  as a function of the module (`confirmed`, `bytes`): bind it by name
  (`Balance {confirmed = conf, ..}`).
- `def {net = btc}` of an `ApiConfig` is an ambiguous record update under
  `import Haskoin` (`XKey` has `net` too): build `ApiConfig {..}` instead,
  as the README does.

## Health

- `/health` is `Health`: `ok`, `text` and a list of `Check` (type, ok,
  degraded, text, data). A new type of check: a record, a `Detail` constructor, its
  name in `checkType` and `readDetail`, a `...Check` judge, a shape in
  `checkJson`, and the generators of `Gen.hs` (`Detail`, `knownTypes`).
- Record updates of `rpc`, `synced`, `headers`, `blocks`, `age`, `maxAge`,
  `reorganising` are ambiguous (several check records have them): build
  the record whole, or with a helper (`offline`, `blocksOf` of `DataSpec`).
- `h.ok`, `c.ok` and `c.degraded` are `HasField` instances, not fields: a
  client needs the type imported with `(..)`, and the record of a detail
  (`NodeHealth (..)`) for its fields, as the README example does.
- The `Pairs` function of each record writes both `toJSON` and
  `toEncoding`, in order; the check writes its data with `detailEncoding`.
  The examples of `healthCheckDoc` were printed by the encoder from a
  `main` (`stack exec -- ghc`), then cut with string gaps.
- The Blockchain.info types keep their peer fields (`connected`,
  `relayed`). `EventFilterLoad` and `EventFilterAdd` stay: the Bloom filter
  of a client of `/events`.
